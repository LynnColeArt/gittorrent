"""Remote end of one seeder session. Runs on the SSH host with Python 3."""
import asyncio
import os
import socket
import struct
import sys

path, udp, tcp = sys.argv[1:]
connections = set()


async def copy(reader, writer):
    while True:
        data = await asyncio.wait_for(reader.read(65536), 120)
        if not data:
            return
        writer.write(data)
        await writer.drain()


async def peer(reader, writer):
    if len(connections) >= 64:
        writer.close()
        return
    connections.add(writer)
    upstream = None
    tasks = []
    try:
        source, upstream = await asyncio.wait_for(asyncio.open_unix_connection(path), 10)
        tasks = [asyncio.create_task(copy(reader, upstream)), asyncio.create_task(copy(source, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        writer.close()
        if upstream:
            upstream.close()
        connections.discard(writer)


async def serve():
    loop = asyncio.get_running_loop()
    replies = asyncio.StreamReader()
    await loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(replies), sys.stdin.buffer)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", int(udp)))
        sock.setblocking(False)
        async with await asyncio.start_server(peer, "0.0.0.0", int(tcp)) as server:
            sys.stdout.buffer.write(struct.pack("!HH", sock.getsockname()[1], server.sockets[0].getsockname()[1]))
            # One outstanding datagram keeps source addresses on this host
            # and bounds memory even when the publisher is slow.
            while not replies.at_eof():
                try:
                    data, sender = await asyncio.wait_for(loop.sock_recvfrom(sock, 4097), 1)
                except asyncio.TimeoutError:
                    continue
                if not 0 < len(data) <= 4096:
                    continue
                sys.stdout.buffer.write(struct.pack("!H", len(data)) + data)
                size, = struct.unpack("!H", await replies.readexactly(2))
                if size:
                    answer = await replies.readexactly(size)
                    try:
                        sock.sendto(answer, sender)
                    except OSError:
                        pass


try:
    asyncio.run(serve())
except asyncio.IncompleteReadError:
    pass
finally:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
