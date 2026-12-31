package mailer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLogMailerWritesTheTextAndReturnsAnID(t *testing.T) {
	var buf bytes.Buffer
	l := &Log{Out: &buf}
	id, err := l.Send(context.Background(), Message{To: "ann@example.com", Subject: "Hi", Text: "body", HTML: "<p>x</p>"})
	if err != nil || !strings.HasPrefix(id, "log-") {
		t.Fatalf("id %q err %v", id, err)
	}
	if next, _ := l.Send(context.Background(), Message{To: "ann@example.com", Subject: "Hi", Text: "body"}); next == id {
		t.Fatalf("two sends share the id %q", id)
	}
	if got := buf.String(); !strings.Contains(got, "mail to ann@example.com: Hi\nbody\n") || strings.Contains(got, "<p>") {
		t.Errorf("log wrote %q", got)
	}
}

func TestPermanentSendError(t *testing.T) {
	if PermanentSendError(nil) || PermanentSendError(errors.New("dial tcp: timeout")) {
		t.Error("plain errors are not permanent")
	}
	perm := fmt.Errorf("mailer: rcpt: %w", &SendError{Status: 550, Permanent: true, Msg: "no such user"})
	if !PermanentSendError(perm) {
		t.Error("a wrapped 5xx rejection is permanent")
	}
	if PermanentSendError(&SendError{Status: 429, Msg: "slow down"}) {
		t.Error("429 is not permanent")
	}
	if got := perm.Error(); !strings.Contains(got, "550") || !strings.Contains(got, "no such user") {
		t.Errorf("message %q", got)
	}
}

// Refused is a send the provider definitely did not take; anything that
// may have been accepted before it failed is not.
func TestRefused(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("dial tcp: i/o timeout"), false},
		{fmt.Errorf("wrapped: %w", &SendError{Status: 422, Permanent: true, Msg: "to"}), true},
		{&SendError{Status: 550, Permanent: true, Msg: "no such user"}, true},
		{&SendError{Status: 403, Msg: "domain not verified"}, true},
		{&SendError{Status: 409}, false},
		{&SendError{Status: 429, Msg: "slow down"}, false},
		{&SendError{Status: 500, Msg: "internal"}, false},
	} {
		if got := Refused(tc.err); got != tc.want {
			t.Errorf("Refused(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
