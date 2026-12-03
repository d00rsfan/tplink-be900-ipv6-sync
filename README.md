# TP-Link Archer BE900 IPv6 rule synchronizer

`ipv6-watch` is a Linux utility for the **TP-Link Archer BE900 (BE24000 Quad-Band Wi-Fi 7 Router)**. It prints the current preferred IPv6 address at startup and listens for kernel address notifications. With router settings configured, it synchronizes the destination of one existing IPv6 firewall rule by name and reads the rule back after each update.

## Build and configure

Build with Cargo and the OpenSSL development library. The `Cargo.lock` file pins the dependency versions.

```sh
cargo build --release --locked
install -m 600 .env.example .env
```

Edit `.env` and replace the example values with your interface, router address, rule name, and local administrator password. For an extracted release, put `.env` beside `ipv6-watch` so it works from any directory. If there's no `.env` beside the executable, the program checks the working directory. This lets the build above use the project root's `.env` when run from there.

| Setting | CLI option | Value |
| --- | --- | --- |
| `IPV6_SYNC_INTERFACE` | `--interface` or positional interface | Linux interface that has the IPv6 address |
| `IPV6_SYNC_ROUTER_IP` | `--router-ip` | Router's LAN IP address |
| `IPV6_SYNC_RULE_NAME` | `--rule-name` | Exact name of one existing IPv6 firewall rule |
| `IPV6_SYNC_ROUTER_PASSWORD` | `--router-password` | Router's local administrator password |

An explicit CLI value takes precedence over the corresponding environment variable, which in turn takes precedence over `.env`. Prefer `.env` for the password. Single-quote passwords with spaces, `#`, or `$` in the file.

```sh
./target/release/ipv6-watch
```

The program uses the encrypted local HTTP API implemented by the router firmware. The SG CLS L1 STAGE2 encryption profile has been tested on an Archer BE900. Access the router over a trusted LAN.

## GitHub releases

Pushing a version tag such as `v0.1.0` runs the tests and builds the Linux x86-64 executable on Ubuntu 24.04. The workflow publishes `ipv6-watch-linux-x86_64.tar.gz` as a GitHub Release asset for that tag. The archive contains `ipv6-watch` and `.env.example`. The executable uses the system OpenSSL 3 library.

## Behavior

- `CURRENT` shows the preferred address at startup or `none` if the interface has no usable address yet. `NEW` reports newly usable addresses.
- The updater reconciles at startup and when the selected IPv6 changes. It prefers stable global unicast addresses and chooses the newest one when stable addresses overlap. `--include-temporary` also considers IPv6 privacy addresses.
- The updater sends the full IPv6 address. It keeps the rule's name, service type, port, protocol, and enabled status. An address that already matches requires only a read.
- A transient router failure triggers retries with exponential backoff up to a one-minute delay. A newer address supersedes an older pending update. A fatal synchronization failure exits with an error.
- The watcher follows the configured interface name if Linux recreates the interface.
- Supply only the interface to watch without router configuration, or use `--watch-only` to disable synchronization even when router settings are present.

```sh
./target/release/ipv6-watch --interface enp1s0 --watch-only
```

## Router HTTP API

Each synchronization attempt opens a fresh local administrator session. The successful path sends six `POST` requests when the rule already has the selected IPv6 address and eight when the rule needs an update. The client connects to `http://<router-ip>` on port 80. The `;stok=` segment is empty before login and carries the session token afterward.

| Step | Path | Form fields before encryption | Response used by the client |
| --- | --- | --- | --- |
| 1. Read firmware settings | `/cgi-bin/luci/;stok=/device_config?form=config` | `operation=read` | `data.certification` selects the encryption profile. |
| 2. Read the password key | `/cgi-bin/luci/;stok=/login?form=keys` | `operation=read` | `data.password` contains the public RSA key for encrypting the password. |
| 3. Read login parameters | `/cgi-bin/luci/;stok=/login?form=auth` | `operation=read` | `data.key` contains the public RSA key for the login `sign` field. `data.seq` supplies the sequence number. |
| 4. Log in | `/cgi-bin/luci/;stok=/login?form=login` | `operation=login&password=<hex RSA ciphertext>` | `data.stok` becomes the session token. |
| 5. Read IPv6 rules | `/cgi-bin/luci/;stok=<token>/admin/nat?form=fr6` | `operation=load` | The client selects the one rule with the configured name and compares its `ip` with the selected IPv6 address. |
| 6. Update if the address differs | Same `form=fr6` path | `operation=update&key=<key>&new=<JSON>&old=<JSON>` | The client checks `success`. |
| 7. Verify after an update | Same `form=fr6` path | `operation=load` | The client verifies the saved IPv6 address, name, type, port, protocol, and enabled status. |
| Last. Log out | `/cgi-bin/luci/;stok=<token>/admin/system?form=logout` | Empty string | The client checks `success`. |

`old` is the rule just read from the router. `new` is its copy with the new `ip`. Both are serialized as JSON strings and carry the same random 21-character `key`, which is also sent as a top-level form field.

### HTTP body and encryption

Steps 1–3 send `operation=read` directly. Starting with login, the HTTP body is a URL-encoded form with `sign=<hex>&data=<base64>`. This includes logout, where the encrypted inner body is an empty string.

- `data` is the inner form encrypted with AES-128-CBC and PKCS#7 padding, then encoded as standard Base64. The client generates a 16-byte key and IV for each session.
- On the tested SG CLS L1 STAGE2 profile, login uses RSA PKCS#1 v1.5 for the inner `password` field and RSA-OAEP for `sign`. The login `sign` carries the AES key and IV, a SHA-256 hash of `admin` concatenated with the password, and `s = seq + length of the Base64 data`.
- After login on that profile, `sign` uses HMAC-SHA256 over `h=<SHA-256 of the Base64 data>&s=<sequence plus Base64 data length>`. The HMAC key is the string `k=<AES key>&i=<IV>`. The client computes and concatenates the hex HMACs for successive chunks of up to 53 bytes.
- Encrypted replies normally carry Base64 ciphertext in `data`. The client decrypts it with the session key and IV, parses the JSON, and checks `success` in addition to HTTP status `200`.

### Headers and cookies

```http
Content-Type: application/x-www-form-urlencoded
Accept: application/json, text/plain, */*
Cache-Control: no-cache
Origin: http://<router-ip>
Referer: http://<router-ip>/webpages/index.html
```

`reqwest` starts each session with an empty in-memory cookie store. The router supplies cookie names and values through `Set-Cookie`, and the client adds matching cookies to later requests in the `Cookie` header. The `stok` token travels separately in the URL path. Each request has a six-second timeout.

Synchronization runs at startup with a suitable IPv6 address, when the selected address changes, and when retrying a transient failure. During normal idle operation, the program waits for Linux Netlink events. `--watch-only` makes zero router requests.

## Local data

Keep real settings in `.env` and router traces in `.router-research/`. Both are Git-ignored. Before publishing, check staged changes and commit metadata for real IPs, hostnames, rule names, user names, email addresses, and absolute paths. Treat browser exports, packet captures, cookies, and credentials as private. Use documentation IP addresses in examples.
