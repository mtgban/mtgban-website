# Droplet zero-downtime deploy

Pushing a `vX.Y.Z` or `magic-*` tag triggers
`.github/workflows/magic-deploy.yml`, which SSHes into the droplet and runs
`deploy/deploy.sh`. The script builds the tag in the **idle** port's checkout,
starts it, waits for `/healthz?stores=all` (the datastore in, and every store
loaded or given up on), flips nginx to it, then drains and stops the old
instance. nginx always points at `127.0.0.1` via the `mtgban` upstream; only
the port behind it changes.

## Layout

Each port runs from its **own** checkout, so building new code/assets never
mutates files under the live instance (templates are cached at boot, but
`/css` `/js` `/img` are served from disk per-request — a shared checkout would
404 hashed assets mid-deploy):

```
/home/koda/src/mtgban-website/        control repo — runs deploy.sh, nothing serves from here
/home/koda/src/mtgban-website-8081/   runtime checkout for mtgban@8081 (own binary, datastore, logs)
/home/koda/src/mtgban-website-8082/   runtime checkout for mtgban@8082
```

`git checkout --force` resets only tracked files, so each checkout's untracked
datastore + logs persist across deploys.

## One game per droplet

A droplet serves exactly one game, so every host uses the same names — ports
8081/8082, the `mtgban@` unit, `upstream mtgban`, checkouts at
`mtgban-website-<port>`. Nothing about a host's layout depends on which game
it serves.

The one thing that does is the config the binary is started with, and that is
settled once, at setup:

```bash
GAME=yugioh ./deploy/bootstrap.sh     # bakes -cfg b2://mtgban-config/yugioh/config.json
                                      # into the unit it installs
```

Which is why `deploy.sh` takes no game and every workflow invokes it
identically:

```bash
deploy/deploy.sh <ref>
```

One deploy runs at a time on a host. `deploy.sh` holds `flock` on
`~/src/.mtgban-deploy.lock` for the whole swap and waits (`LOCK_WAIT`) for
one already running, and each `<game>-deploy.yml` queues behind its own
running workflow. The hourly self-cycle passes `--live`, which `deploy.sh`
resolves to the serving ref only once it holds the lock. Every workflow first
waits for `ci.yml` to have passed on the commit (`ci-passed.yml`), and the
droplet ones deploy that very commit; a manual run can skip the wait with
`skip_ci`, and then deploys the ref as it stands.

## Host packages

`deploy/host-packages.sh` is the list of what the droplet needs from the
distro — nginx and its brotli modules, certbot and its nginx plugin,
build-essential, git, curl. One list, read by `cloud-init.sh` on a new droplet
and by `bootstrap.sh` on every run, and idempotent either way:

```bash
./deploy/host-packages.sh      # as the deploy user, or as root
```

Run it on its own to pick up a package added to the list without re-running
the whole bootstrap. The Go toolchain is deliberately not in it: that comes
from go.dev at the version `go.mod` names, which is `bootstrap.sh`'s job
because `bootstrap.sh` is what has the repo to read it from.

## Provisioning a new droplet

`deploy/cloud-init.sh` goes in the **User data** box when creating the droplet
(or `doctl compute droplet create --user-data-file deploy/cloud-init.sh`). Set
`GAME` on the second line first. It runs once as root and prepares the host:
deploy user with the keys DO injected, packages, the Go toolchain, the control
repo, and an empty `/etc/mtgban.env`.

It stops before secrets on purpose. User data stays readable for the life of
the droplet through the metadata service at `169.254.169.254`, so anything
pasted there is readable by every process on the box. The login banner names
the steps left: fill in `/etc/mtgban.env`, then run `bootstrap.sh`.

## One-time droplet setup

The quick path: run **`./deploy/bootstrap.sh`** from the control repo (as the
deploy user, not root). It's idempotent and handles the distro packages (via
`host-packages.sh`), the Go toolchain go.mod asks for, the checkouts,
systemd unit, placeholder secrets file, sudoers rule, nginx upstream include,
and the boot instance — then prints the manual follow-ups (real secrets, the
nginx server block edit, retiring any old unit, GitHub deploy key/secrets).

So a fresh droplet needs nothing installed beforehand: clone the repo and run
it. An existing host keeps whatever it already has — packages already present
are left alone, and a Go newer than go.mod's is not downgraded.

The steps below document what it does, for reference or manual setup.

### 1. Install the template unit, remove the old single unit

`deploy/mtgban.service.in` is a template, not a unit: `bootstrap.sh` fills in
the deploy user, the checkout prefix and the game's config path, and installs
the result as `mtgban@.service`. To do it by hand:

```bash
cd /home/koda/src/mtgban-website
sed -e 's|@GAME@|magic|' -e 's|@USER@|koda|g' \
    -e 's|@CO_PREFIX@|/home/koda/src/mtgban-website-|g' \
    -e 's|@CFG@|b2://mtgban-config/magic/config.json|' \
    deploy/mtgban.service.in | sudo tee /etc/systemd/system/mtgban@.service
sudo systemctl daemon-reload

# retire the old single-instance unit
sudo systemctl disable --now mtgban.service || true
```

### 2. Create the secrets env file (NOT in git)

The unit reads `BAN_SECRET` and the B2 config credentials from
`/etc/mtgban.env` via `EnvironmentFile=`. This file lives only on the droplet,
owned by root and mode 600 — it is never committed. Fill in the real values:

```bash
sudo tee /etc/mtgban.env >/dev/null <<'EOF'
BAN_SECRET=XXX
BAN_CONFIG_KEY=XXX
BAN_CONFIG_SECRET=XXX
EOF
sudo chmod 600 /etc/mtgban.env
sudo chown root:root /etc/mtgban.env
```

Format is plain `KEY=value` (no surrounding quotes — values are literal, not
shell-expanded). Both instances read the same file.

### 3. Create the per-port checkouts and start 8081

Clone the repo once per port alongside the control repo, build, and start 8081
as the boot instance:

```bash
cd /home/koda/src
ORIGIN=$(git -C mtgban-website remote get-url origin)
git clone "$ORIGIN" mtgban-website-8081
git clone "$ORIGIN" mtgban-website-8082

# If the datastore is a LOCAL file (check `journalctl -u mtgban@8081 | grep
# 'Loading datastore from'` — bare filename = local, b2://|https:// = remote),
# copy it into each checkout so the first boot doesn't have to refetch. Skip
# this if the datastore is remote. Adjust the filename to your config's
# datastore_path. It's untracked, so it survives future `git checkout`s.
# cp mtgban-website/AllPrintings.json.xz mtgban-website-8081/
# cp mtgban-website/AllPrintings.json.xz mtgban-website-8082/

# Build and start the boot instance.
( cd mtgban-website-8081 && go build -o mtgban-website . )
sudo systemctl enable --now mtgban@8081

# the datastore and the stores take a while to load; poll until 200:
curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8081/healthz?stores=all'
```

### 4. nginx upstream + server block

Create the upstream include, and install the script that rewrites it. Both stay
root's: nginx opens the log files its config names as root, so a deploy user
who could write the include could write files as root.

```bash
echo 'upstream mtgban { server 127.0.0.1:8081; }' | sudo tee /etc/nginx/conf.d/mtgban_upstream.conf
sudo install -o root -g root -m 755 /home/koda/src/mtgban-website/deploy/flip-upstream.sh /usr/local/sbin/mtgban-flip
```

A deploy does not update that copy: after a change to `flip-upstream.sh`, read
it and run the `install` line again.

On a host set up before this script, `koda` owns the include and `deploy.sh`
writes it directly. To move the host over, run the `install` line above, then
the sudoers block in step 5, and only then:

```bash
sudo chown root:root /etc/nginx/conf.d/mtgban_upstream.conf
```

A release from before this script cannot switch nginx on a host moved over. To
deploy one, hand the include back first, and take it back afterwards:

```bash
sudo chown koda:koda /etc/nginx/conf.d/mtgban_upstream.conf
```

Point the site at the upstream — in the `xxx.mtgban.com` server block:

```nginx
location / {
    proxy_pass http://mtgban;          # was http://localhost:8080
    proxy_read_timeout 300;
    proxy_connect_timeout 300;
    proxy_send_timeout 300;

    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-Host  $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
}

# Take bodies up to the app's own cap (MaxUploadBodySize, upload.go), not
# nginx's 1m default.
client_max_body_size 10m;

# The site's pages for errors nginx raises itself, served from disk so they
# show while no instance answers.
error_page 413 /errors/413.html;
error_page 502 504 /errors/502.html;
location ^~ /errors/ {
    internal;
    root /var/www/mtgban;
}
```

Log how long each request took. In the `http` block of `/etc/nginx/nginx.conf`,
replace the `access_log` line with:

```nginx
log_format timed '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                 '"$http_referer" "$http_user_agent" rt=$request_time ttfb=$upstream_header_time up=$upstream_addr';
access_log /var/log/nginx/access.log timed;
```

That is nginx's default format with three fields at the end, times in seconds:
`rt` is the whole request, the download to the reader included; `ttfb` is how
long the site took to start answering; `up` is the instance that answered. The
last two are `-` where nginx answered by itself.

Then `sudo nginx -t && sudo systemctl reload nginx`.

`deploy.sh` copies `errors/` into `/var/www/mtgban/errors` on every deploy.
`bootstrap.sh` creates that directory; on a host set up before it did, create
it once and fill it from the control repo:

```bash
sudo install -d -o koda -g koda -m 755 /var/www/mtgban/errors
install -m 644 /home/koda/src/mtgban-website/errors/*.html /var/www/mtgban/errors/
```

### 5. Passwordless sudo for the deploy commands

`deploy.sh` needs to start/restart/stop/enable/disable the instances
and reload nginx without a password. Confirm the systemctl path first
(`which systemctl`, usually `/usr/bin/systemctl`), then:

```bash
sudo tee /etc/sudoers.d/mtgban-deploy >/dev/null <<'EOF'
koda ALL=(root) NOPASSWD: /usr/bin/systemctl start mtgban@8081, \
    /usr/bin/systemctl start mtgban@8082, \
    /usr/bin/systemctl restart mtgban@8081, \
    /usr/bin/systemctl restart mtgban@8082, \
    /usr/bin/systemctl stop mtgban@8081, \
    /usr/bin/systemctl stop mtgban@8082, \
    /usr/bin/systemctl enable mtgban@8081, \
    /usr/bin/systemctl enable mtgban@8082, \
    /usr/bin/systemctl disable mtgban@8081, \
    /usr/bin/systemctl disable mtgban@8082, \
    /usr/bin/systemctl reload nginx, \
    /usr/sbin/nginx -t, \
    /usr/local/sbin/mtgban-flip 8081, \
    /usr/local/sbin/mtgban-flip 8082
EOF
sudo visudo -cf /etc/sudoers.d/mtgban-deploy   # validate
```

The hourly self-cycle job runs as root, so it runs a root-owned copy of
`self-cycle.sh` in `/usr/local/sbin` rather than the checkout's, which `koda`
can write to. `bootstrap.sh` installs it. On a host set up before it did, and
again after any change to `self-cycle.sh`, read the script and install it:

```bash
sudo install -o root -g root -m 755 /home/koda/src/mtgban-website/deploy/self-cycle.sh /usr/local/sbin/mtgban-self-cycle
```

A host set up before then also needs its unit pointed at the copy, once:

```bash
sudo sed -i -e 's|^ExecStart=.*|ExecStart=/usr/local/sbin/mtgban-self-cycle|' -e 's|^WorkingDirectory=|Environment=REPO_DIR=|' /etc/systemd/system/mtgban-self-cycle.service
sudo systemctl daemon-reload
```

### 6. Deploy SSH key for GitHub Actions

On the droplet, create a dedicated keypair and authorize it for `koda`:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/gh_deploy -N '' -C 'github-actions-deploy'
cat ~/.ssh/gh_deploy.pub >> ~/.ssh/authorized_keys
cat ~/.ssh/gh_deploy        # private key -> GitHub secret DROPLET_SSH_KEY
```

### 7. GitHub repo secrets

```bash
gh secret set DROPLET_HOST     --body "<droplet-ip>"
gh secret set DROPLET_SSH_USER --body "koda"
gh secret set DROPLET_SSH_KEY  < ~/.ssh/gh_deploy   # the private key generated above
```

## Deploying

```bash
git tag v1.2.3
git push origin v1.2.3
```

The workflow runs `deploy.sh` with that tag's commit on the droplet. You can
also trigger a manual run (any ref) from the Actions tab via
`workflow_dispatch`.

## Rollback

**A failed deploy rolls itself back.** Whatever goes wrong — the build, a
startup that never reaches `/healthz`, an instance that dies in the first
seconds of real traffic, a cancelled run or a dropped SSH session — the script
restores the nginx upstream, restarts and re-enables the previous instance,
stops the new one, and exits non-zero. The site is left on the release that
was working, and the log says which one that is. The idle checkout is
deliberately left at the failed ref so it can be inspected; the next deploy
overwrites it.

What makes that possible: the old instance is not stopped until the new
one has served for `SETTLE_SECONDS` past the flip, and boot autostart is not
moved until then either, so a reboot mid-failure comes back on the good
release.

**To roll back a deploy that succeeded** — one that passed its checks and only
looked wrong later — re-deploy the previous tag: run the workflow manually
with that ref (the tag is already on the remote, so pushing it again starts
nothing). The script builds and flips to
whatever ref it is given, so rolling back is the same path as rolling forward.
