# zping

A ping command i wrote in Zig. Linux only as far as I know; I dont care about other platforms. It sends real ICMP packets, not a wrapper around `/bin/ping`.

## Quick start

Build and run from the repo:

```sh
git clone https://github.com/Scripted-db/zping
cd zping
zig build
./zig-out/bin/zping 127.0.0.1
```

`zig build` leaves the binary at `./zig-out/bin/zping`. you can use that path, or set it up as an alias to run `zping` from anywhere.

## Install

Copy the binary into `~/.local/bin`:

```sh
zig build --prefix ~/.local
```

That installs to `~/.local/bin/zping`. If that directory is on your PATH, you can run:

```sh
zping 8.8.8.8
```

If `zping` is not found, just add this to your shell config (e.g. `~/.bashrc`):

```sh
export PATH="$HOME/.local/bin:$PATH"
```

## Flags

`zping -help` (also `-h`, `--help`).

- `-c <count>` stop after N packets (default: unlimited)
- `-i <seconds>` seconds between pings (default: 1, ignored with `-f`)
- `-t <seconds>` per-packet timeout (default: 1)
- `-s <bytes>` icmp payload size (default: 56, max 1472)
- `-f` flood ping, send as fast as possible

```sh
zping -c 4 8.8.8.8
zping -s 100 -c 10 127.0.0.1
zping -f 127.0.0.1
```

## Permission denied?

On Arch you usually dont need root. If you see `permission denied`, run this once (adjust the path if you didnt install to `~/.local`):

```sh
sudo setcap cap_net_raw+ep $(command -v zping)
```

Dont use `sudo zping`. That asks for your password every time.

## Test

```sh
zig build test
```
