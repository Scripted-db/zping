const std = @import("std");
const c = std.c;
const mem = std.mem;
const posix = std.posix;
const Io = std.Io;
const net = std.Io.net;

const icmp_header_bytes = 8;
const default_packet_size = 56;
const max_packet_size = 1472;

const Config = struct {
    count: u32 = 0,
    interval_sec: u32 = 1,
    timeout_ms: u32 = 1000,
    packet_size: u32 = default_packet_size,
    flood: bool = false,
};

const PingError = error{
    RequestTimeout,
    PermissionDenied,
};

var bailing = std.atomic.Value(bool).init(false);

fn handle_ctrl_c(sig: posix.SIG) callconv(.c) void {
    _ = sig;
    bailing.store(true, .release);
}

fn setup_ctrl_c() void {
    posix.sigaction(posix.SIG.INT, &.{
        .handler = .{ .handler = handle_ctrl_c },
        .mask = std.mem.zeroes(posix.sigset_t),
        .flags = 0,
    }, null);
}

fn wait_interval(sec: u32) void {
    var nap = c.timespec{ .sec = @intCast(sec), .nsec = 0 };
    while (!bailing.load(.acquire)) {
        switch (c.errno(c.nanosleep(&nap, &nap))) {
            .SUCCESS => return,
            .INTR => continue,
            else => return,
        }
    }
}

fn now_ns() u64 {
    var t: c.timespec = undefined;
    _ = c.clock_gettime(c.CLOCK.MONOTONIC, &t);
    return @as(u64, @intCast(t.sec)) * std.time.ns_per_s + @as(u64, @intCast(t.nsec));
}

fn icmp_checksum(bytes: []const u8) u16 {
    var total: u32 = 0;
    var i: usize = 0;
    while (i + 1 < bytes.len) : (i += 2) {
        total += (@as(u32, bytes[i]) << 8) | bytes[i + 1];
    }
    if (i < bytes.len) total += @as(u32, bytes[i]) << 8;
    while (total >> 16 != 0) total = (total & 0xffff) + (total >> 16);
    return @truncate(~total);
}

fn make_echo_packet(our_id: u16, seq: u16, packet_size: u32, out: []u8) void {
    const total = icmp_header_bytes + packet_size;
    out[0] = 8;
    @memset(out[1..total], 0);
    mem.writeInt(u16, out[4..6], our_id, .big);
    mem.writeInt(u16, out[6..8], seq, .big);
    mem.writeInt(u16, out[2..4], icmp_checksum(out[0..total]), .big);
}

fn looks_like_ours(raw: []const u8, seq: ?u16) bool {
    if (raw.len < 8 or raw[0] != 0 or raw[1] != 0) return false;
    if (seq) |s| return mem.readInt(u16, raw[6..8], .big) == s;
    return true;
}

fn print_help() void {
    std.debug.print(
        \\usage: zping [options] <host>
        \\
        \\options:
        \\  -c <count>     stop after <count> packets
        \\  -i <seconds>   seconds between pings (default: 1)
        \\  -t <seconds>   per-packet timeout (default: 1)
        \\  -s <bytes>     icmp payload size (default: 56)
        \\  -f             flood ping (send as fast as possible)
        \\  -help          show this help
        \\
    , .{});
}

fn usage() noreturn {
    print_help();
    std.process.exit(64);
}

fn parse_u32(raw: []const u8) u32 {
    return std.fmt.parseInt(u32, raw, 10) catch usage();
}

fn parse_args(args: *std.process.Args.Iterator) struct { cfg: Config, host: []const u8 } {
    var cfg: Config = .{};
    var host: ?[]const u8 = null;

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "-help") or std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            print_help();
            std.process.exit(0);
        } else if (std.mem.eql(u8, arg, "-c")) {
            cfg.count = parse_u32(args.next() orelse usage());
        } else if (std.mem.eql(u8, arg, "-i")) {
            cfg.interval_sec = parse_u32(args.next() orelse usage());
        } else if (std.mem.eql(u8, arg, "-t")) {
            const sec = parse_u32(args.next() orelse usage());
            cfg.timeout_ms = sec * std.time.ms_per_s;
        } else if (std.mem.eql(u8, arg, "-s")) {
            cfg.packet_size = parse_u32(args.next() orelse usage());
            if (cfg.packet_size > max_packet_size) usage();
        } else if (std.mem.eql(u8, arg, "-f")) {
            cfg.flood = true;
        } else if (arg[0] == '-') {
            usage();
        } else if (host != null) {
            usage();
        } else {
            host = arg;
        }
    }

    return .{ .cfg = cfg, .host = host orelse usage() };
}

fn open_sock() !c.fd_t {
    const fd = c.socket(c.AF.INET, c.SOCK.DGRAM, c.IPPROTO.ICMP);
    switch (c.errno(fd)) {
        .SUCCESS => return fd,
        .PERM, .ACCES => return PingError.PermissionDenied,
        else => |err| return posix.unexpectedErrno(err),
    }
}

fn resolve_target(io: Io, host: []const u8) net.Ip4Address {
    if (net.IpAddress.parseIp4(host, 0)) |parsed| return parsed.ip4 else |_| {}

    const hostname = net.HostName.init(host) catch {
        std.debug.print("zping: invalid host name: {s}\n", .{host});
        std.process.exit(64);
    };

    var lookup_buffer: [32]net.HostName.LookupResult = undefined;
    var lookup_queue: Io.Queue(net.HostName.LookupResult) = .init(&lookup_buffer);
    net.HostName.lookup(hostname, io, &lookup_queue, .{
        .port = 0,
        .family = .ip4,
    }) catch |err| {
        const msg: []const u8 = switch (err) {
            error.UnknownHostName, error.NoAddressReturned => "unknown host",
            else => "name lookup failed",
        };
        std.debug.print("zping: {s}: {s}\n", .{ msg, host });
        std.process.exit(64);
    };

    var ip: ?net.Ip4Address = null;
    while (lookup_queue.getOne(io)) |result| {
        switch (result) {
            .address => |addr| switch (addr) {
                .ip4 => |a| ip = ip orelse a,
                else => {},
            },
            .canonical_name => {},
        }
    } else |_| {}

    return ip orelse {
        std.debug.print("zping: unknown host: {s}\n", .{host});
        std.process.exit(64);
    };
}

fn send_echo(
    fd: c.fd_t,
    dest: *const c.sockaddr.in,
    our_id: u16,
    seq: u16,
    packet_size: u32,
    out: []u8,
) !void {
    const total = icmp_header_bytes + packet_size;
    make_echo_packet(our_id, seq, packet_size, out);

    const wrote = c.sendto(fd, out.ptr, total, 0, @ptrCast(dest), @sizeOf(c.sockaddr.in));
    switch (c.errno(wrote)) {
        .SUCCESS => {},
        else => |err| return posix.unexpectedErrno(err),
    }
}

fn poll_recv(fd: c.fd_t, inbox: []u8, timeout_ms: i32) !?[]const u8 {
    var pollers = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.IN, .revents = 0 }};
    if (try posix.poll(&pollers, timeout_ms) == 0) return null;

    var from: c.sockaddr = undefined;
    var from_len: c.socklen_t = @sizeOf(c.sockaddr);
    const got = c.recvfrom(fd, inbox.ptr, inbox.len, 0, &from, &from_len);
    switch (c.errno(got)) {
        .SUCCESS => return inbox[0..@intCast(got)],
        else => |err| return posix.unexpectedErrno(err),
    }
}

fn recv_echo(
    fd: c.fd_t,
    seq: ?u16,
    timeout_ms: u32,
    inbox: []u8,
) !?u64 {
    const t0 = now_ns();
    const until = t0 + timeout_ms * std.time.ns_per_ms;

    while (timeout_ms == 0 or now_ns() < until) {
        const left: i32 = if (timeout_ms == 0) 0 else @intCast((until - now_ns()) / std.time.ns_per_ms);
        if (timeout_ms != 0 and left <= 0) return null;

        const raw = try poll_recv(fd, inbox, left) orelse return null;
        if (looks_like_ours(raw, seq)) return now_ns() - t0;
    }

    return null;
}

fn drain_replies(fd: c.fd_t, inbox: []u8) !u32 {
    var n: u32 = 0;
    while (try poll_recv(fd, inbox, 0)) |raw| {
        if (looks_like_ours(raw, null)) n += 1;
    }
    return n;
}

fn ping_once(
    fd: c.fd_t,
    dest: *const c.sockaddr.in,
    our_id: u16,
    seq: u16,
    timeout_ms: u32,
    packet_size: u32,
    out: []u8,
    inbox: []u8,
) !u64 {
    try send_echo(fd, dest, our_id, seq, packet_size, out);
    if (try recv_echo(fd, seq, timeout_ms, inbox)) |rtt| return rtt;
    return PingError.RequestTimeout;
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    _ = args.next();
    const parsed = parse_args(&args);
    const cfg = parsed.cfg;
    const host = parsed.host;

    const ip = resolve_target(init.io, host);
    setup_ctrl_c();

    const sock = open_sock() catch |err| {
        if (err == PingError.PermissionDenied) {
            std.debug.print("zping: permission denied (try running this once: sudo setcap cap_net_raw+ep $(command -v zping))\n", .{});
            std.process.exit(1);
        }
        return err;
    };
    defer _ = c.close(sock);

    const dest = c.sockaddr.in{
        .port = 0,
        .addr = @as(u32, @bitCast(ip.bytes)),
    };
    const our_id: u16 = @truncate(@as(u32, @bitCast(c.getpid())));

    var scratch: [256]u8 = undefined;
    var stdout = Io.File.Writer.init(.stdout(), init.io, &scratch);
    const out = &stdout.interface;
    defer out.flush() catch {};

    var ip_buf: [15]u8 = undefined;
    const b = ip.bytes;
    const ip_text = std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch unreachable;
    if (std.mem.eql(u8, host, ip_text)) {
        try out.print("PING {s}: {d} data bytes\n", .{ host, cfg.packet_size });
    } else {
        try out.print("PING {s} ({s}): {d} data bytes\n", .{ host, ip_text, cfg.packet_size });
    }

    var sent: u32 = 0;
    var got_back: u32 = 0;
    var seq: u16 = 0;
    var packet: [icmp_header_bytes + max_packet_size]u8 = undefined;
    var inbox: [icmp_header_bytes + max_packet_size]u8 = undefined;

    while (!bailing.load(.acquire) and (cfg.count == 0 or sent < cfg.count)) {
        seq +%= 1;
        sent += 1;

        if (cfg.flood) {
            try send_echo(sock, &dest, our_id, seq, cfg.packet_size, &packet);
            try out.print(".", .{});
            const replies = try drain_replies(sock, &inbox);
            got_back += replies;
            for (0..replies) |_| try out.print("\x08", .{});
            try out.flush();
        } else {
            const res = ping_once(sock, &dest, our_id, seq, cfg.timeout_ms, cfg.packet_size, &packet, &inbox);
            if (res) |rtt| {
                got_back += 1;
                try out.print("{d} bytes from {s}: icmp_seq={d} time={d:.1} ms\n", .{
                    icmp_header_bytes + cfg.packet_size, ip_text, seq, @as(f64, @floatFromInt(rtt)) / std.time.ns_per_ms,
                });
            } else |err| switch (err) {
                PingError.RequestTimeout => try out.print("Request timeout for icmp_seq {d}\n", .{seq}),
                else => return err,
            }
            try out.flush();
            wait_interval(cfg.interval_sec);
        }
    }

    if (cfg.flood) {
        const replies = try drain_replies(sock, &inbox);
        got_back += replies;
        try out.print("\n", .{});
        try out.flush();
    }

    const loss_pct = if (sent == 0) 0 else (@as(f64, @floatFromInt(sent - got_back)) / @as(f64, @floatFromInt(sent))) * 100;
    try out.print("\n=-= {s} ping statistics =-=\n", .{host});
    try out.print("{d} packets transmitted, {d} packets received, {d:.1}% packet loss\n", .{
        sent, got_back, loss_pct,
    });
}

// checksum wrong = kernel drops it or we never match the reply.
// its literally the smallest sanity check for the one bit of protocol math that has to be exact. so uh yes leave it
test "icmp checksum" {
    const sample = [_]u8{
        0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
        0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70,
    };
    try std.testing.expectEqual(@as(u16, 0xb4b2), icmp_checksum(&sample));
}
