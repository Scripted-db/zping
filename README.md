# zping

A tiny ping I wrote in Zig. As far as I know, its Linux only. I dont care about other platforms; I only use Linux. It sends real ICMP packets and its not a wrapper around `/bin/ping`.

## Quick start

```sh
git clone https://github.com/Scripted-db/zping
cd zping
zig build
./zig-out/bin/zping 127.0.0.1
```

## wanna just use it via `zping <ip>`?

Put it on your PATH so you can just run `zping`:

```sh
zig build --prefix ~/.local
```

Make sure `~/.local/bin` is in your PATH, and then:

```sh
zping 8.8.8.8
```

## Permission denied?

On Arch you usually dont need root. If you see `permission denied`, run this once (adjust the path if you didnt install to `~/.local`):

```sh
sudo setcap cap_net_raw+ep $(command -v zping)
```

Dont use `sudo zping`. That asks for your password every time, and its dumb ig.

## Test

```sh
zig build test
```

## What it doesnt do compared to `ping`

- hostnames / DNS
- `-c`, `-i`, `-t` flags
- IPv6

Maybe later. Who knows. idrc i was bored bruh.
