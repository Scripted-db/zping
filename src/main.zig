const std = @import("std");
const c = std.c;
const mem = std.mem;
const posix = std.posix;
const Io = std.Io;

const settings = struct {
    const packet_bytes = 64;
    const timeout_ms = 1000;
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

fn wait_a_sec() void {
    var nap = c.timespec{ .sec = 1, .nsec = 0 };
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

fn ns_to_ms(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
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

fn make_echo_packet(our_id: u16, seq: u16, out: *[settings.packet_bytes]u8) void {
    out[0] = 8;
    @memset(out[1..], 0);
    mem.writeInt(u16, out[4..6], our_id, .big);
    mem.writeInt(u16, out[6..8], seq, .big);
    mem.writeInt(u16, out[2..4], icmp_checksum(out[0..settings.packet_bytes]), .big);
}

// so recv buffer is either raw icmp or ip+icmp depending on socket type
fn icmp_part(raw: []const u8) []const u8 {
    const looks_like_ip = raw.len >= 20 and (raw[0] >> 4) == 4;
    if (!looks_like_ip) return raw;

    const skip = (@as(usize, raw[0] & 0x0f)) * 4;
    if (raw.len < skip + 8) return &.{};
    return raw[skip..];
}

fn looks_like_ours(raw: []const u8, our_id: u16, seq: u16, dgram: bool) bool {
    const icmp = icmp_part(raw);
    if (icmp.len < 8) return false;
    if (icmp[0] != 0 or icmp[1] != 0) return false;
    if (!dgram and mem.readInt(u16, icmp[4..6], .big) != our_id) return false;
    return mem.readInt(u16, icmp[6..8], .big) == seq;
}

const Socket = struct {
    fd: c.fd_t,
    dgram: bool,
};

fn open_sock() !Socket {
    // dgram icmp socket works without caps on some setups ig, so try that first
    const kinds = [_]struct { kind: c_uint, dgram: bool }{
        .{ .kind = c.SOCK.DGRAM, .dgram = true },
        .{ .kind = c.SOCK.RAW, .dgram = false },
    };
    for (kinds, 0..) |k, i| {
        const fd = c.socket(c.AF.INET, k.kind, c.IPPROTO.ICMP);
        switch (c.errno(fd)) {
            .SUCCESS => return .{ .fd = fd, .dgram = k.dgram },
            .PERM, .ACCES => if (i == kinds.len - 1) return PingError.PermissionDenied,
            else => |err| return posix.unexpectedErrno(err),
        }
    }
    unreachable;
}

fn ping_once(
    sock: Socket,
    dest: *const c.sockaddr.in,
    our_id: u16,
    seq: u16,
    out: *[settings.packet_bytes]u8,
    inbox: *[512]u8,
) !u64 {
    make_echo_packet(our_id, seq, out);

    const t0 = now_ns();
    const wrote = c.sendto(sock.fd, out, out.len, 0, @ptrCast(dest), @sizeOf(c.sockaddr.in));
    switch (c.errno(wrote)) {
        .SUCCESS => {},
        else => |err| return posix.unexpectedErrno(err),
    }

    const until = t0 + settings.timeout_ms * std.time.ns_per_ms;
    while (now_ns() < until) {
        const left: i32 = @intCast((until - now_ns()) / std.time.ns_per_ms);
        if (left <= 0) return PingError.RequestTimeout;

        var pollers = [_]posix.pollfd{.{ .fd = sock.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&pollers, left) == 0) return PingError.RequestTimeout;

        var from: c.sockaddr = undefined;
        var from_len: c.socklen_t = @sizeOf(c.sockaddr);
        const got = c.recvfrom(sock.fd, inbox, inbox.len, 0, &from, &from_len);
        switch (c.errno(got)) {
            .SUCCESS => {},
            else => |err| return posix.unexpectedErrno(err),
        }

        if (looks_like_ours(inbox[0..@intCast(got)], our_id, seq, sock.dgram)) {
            return now_ns() - t0;
        }
    }

    return PingError.RequestTimeout;
}

fn parse_target(args: *std.process.Args.Iterator) []const u8 {
    _ = args.next();
    const host = args.next();
    if (host == null or args.next() != null) {
        std.debug.print("usage: zping <host>\n", .{});
        std.process.exit(64);
    }
    return host.?;
}

const Target = struct {
    name: []const u8,
    ip: std.Io.net.Ip4Address,
};

fn resolve_target(io: Io, host: []const u8) Target {
    const net = std.Io.net;
    if (net.IpAddress.parseIp4(host, 0)) |parsed| {
        return .{ .name = host, .ip = parsed.ip4 };
    } else |_| {}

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
            .address => |addr| {
                if (addr == .ip4 and ip == null) ip = addr.ip4;
            },
            .canonical_name => {},
        }
    } else |_| {}

    return .{
        .name = host,
        .ip = ip orelse {
            std.debug.print("zping: unknown host: {s}\n", .{host});
            std.process.exit(64);
        },
    };
}

fn print_stats(out: *Io.Writer, host: []const u8, sent: u32, got_back: u32) !void {
    const loss_pct = if (sent == 0) 0 else (@as(f64, @floatFromInt(sent - got_back)) / @as(f64, @floatFromInt(sent))) * 100;
    try out.print("\n=-= {s} ping statistics =-=\n", .{host});
    try out.print("{d} packets transmitted, {d} packets received, {d:.1}% packet loss\n", .{
        sent, got_back, loss_pct,
    });
}

pub fn main(init: std.process.Init) !void {
    var args = try std.process.Args.Iterator.initAllocator(init.minimal.args, init.gpa);
    defer args.deinit();
    const host = parse_target(&args);
    const target = resolve_target(init.io, host);

    setup_ctrl_c();

    const sock = open_sock() catch |err| {
        if (err == PingError.PermissionDenied) {
            std.debug.print("zping: permission denied (try running this once: sudo setcap cap_net_raw+ep $(command -v zping))\n", .{});
            std.process.exit(1);
        }
        return err;
    };
    defer _ = c.close(sock.fd);

    const dest = c.sockaddr.in{
        .port = 0,
        .addr = @as(u32, @bitCast(target.ip.bytes)),
    };
    const our_id: u16 = @truncate(@as(u32, @bitCast(c.getpid())));

    var scratch: [256]u8 = undefined;
    var stdout = Io.File.Writer.init(.stdout(), init.io, &scratch);
    const out = &stdout.interface;
    defer out.flush() catch {};

    var ip_buf: [15]u8 = undefined;
    const b = target.ip.bytes;
    const ip_text = std.fmt.bufPrint(&ip_buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch unreachable;
    if (std.mem.eql(u8, target.name, ip_text)) {
        try out.print("PING {s}: {d} data bytes\n", .{ target.name, settings.packet_bytes });
    } else {
        try out.print("PING {s} ({s}): {d} data bytes\n", .{ target.name, ip_text, settings.packet_bytes });
    }

    var sent: u32 = 0;
    var got_back: u32 = 0;
    var seq: u16 = 0;
    var packet: [settings.packet_bytes]u8 = undefined;
    var inbox: [512]u8 = undefined;

    while (!bailing.load(.acquire)) {
        seq +%= 1;
        sent += 1;

        const res = ping_once(sock, &dest, our_id, seq, &packet, &inbox);
        if (res) |rtt| {
            got_back += 1;
            try out.print("{d} bytes from {s}: icmp_seq={d} time={d:.1} ms\n", .{
                settings.packet_bytes, ip_text, seq, ns_to_ms(rtt),
            });
        } else |err| switch (err) {
            PingError.RequestTimeout => try out.print("Request timeout for icmp_seq {d}\n", .{seq}),
            else => return err,
        }
        try out.flush();
        wait_a_sec();
    }

    try print_stats(out, target.name, sent, got_back);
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
