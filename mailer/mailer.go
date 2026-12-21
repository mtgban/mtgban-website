// Package mailer sends the site's mail: one interface, Resend over HTTP, and
// a logging mailer for tests.
package mailer

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

// Message is one mail: a text body, an optional HTML twin and extra headers.
type Message struct {
	To, Subject, Text, HTML string
	// Headers are extra mail headers, for example List-Unsubscribe.
	Headers map[string]string
	// Tags label the mail for the provider's webhook events, never the
	// recipient; Resend sends them, Log drops them.
	Tags map[string]string
}

// Mailer sends one message and returns the provider's id, "" when it has none.
type Mailer interface {
	Send(ctx context.Context, m Message) (string, error)
}

// Log writes mail to Out instead of sending it, for development and tests.
type Log struct {
	Out io.Writer
}

// logSeq numbers logged mails, so each gets its own id.
var logSeq atomic.Uint64

// Send implements Mailer; the id is unique per call, as a provider's would be.
func (l *Log) Send(_ context.Context, m Message) (string, error) {
	_, err := fmt.Fprintf(l.Out, "mail to %s: %s\n%s\n", m.To, m.Subject, m.Text)
	return fmt.Sprintf("log-%d-%d", time.Now().UnixNano(), logSeq.Add(1)), err
}
