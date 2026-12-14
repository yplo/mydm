# SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
# SPDX-License-Identifier: LGPL-3.0-only
# Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
"""Lab: hand ports of this PC's VMware network to a lab server in the Podman machine.

UDP goes as Docker's `docker-proxy` does it: one connected socket per client, so only answers from
the port it called come back. A network boot server that works through this also works on a NAS
whose Docker runs with --iptables=false (docs/NETBOOT.md "MyDM on a NAS or behind a reverse proxy").

  python server/deploy/lab-port-relay.py --listen 192.168.243.1 --to <address of the Podman machine> \
      udp:69:1069 tcp:19981:19981 tcp:19990:19990

Runs until stopped. It listens only on the given address.
"""
import argparse
import asyncio
import socket


async def tcp(listen, port, to, to_port):
    async def pump(reader, writer):
        try:
            while data := await reader.read(1 << 18):
                writer.write(data)
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
        except OSError:
            writer.close()

    async def client(reader, writer):
        try:
            back_reader, back_writer = await asyncio.open_connection(to, to_port)
        except OSError as e:
            print(f"tcp {port}: {e}", flush=True)
            writer.close()
            return
        await asyncio.gather(pump(reader, back_writer), pump(back_reader, writer))
        back_writer.close()
        writer.close()

    return await asyncio.start_server(client, listen, port)


class Back(asyncio.DatagramProtocol):
    """The socket towards the server for one client."""

    def __init__(self, front, client):
        self.front, self.client = front, client

    def datagram_received(self, data, _):
        self.front.sendto(data, self.client)


class Front(asyncio.DatagramProtocol):
    def __init__(self, to, to_port):
        self.to, self.to_port, self.back = to, to_port, {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, client):
        asyncio.ensure_future(self.forward(data, client))

    async def forward(self, data, client):
        if client not in self.back:
            print(f"udp: {client[0]}:{client[1]} {data[:60]!r}", flush=True)
            loop = asyncio.get_running_loop()
            self.back[client] = loop.create_task(loop.create_datagram_endpoint(
                lambda: Back(self.transport, client), remote_addr=(self.to, self.to_port)))
        transport, _ = await self.back[client]
        transport.sendto(data)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", required=True)
    ap.add_argument("--to", required=True)
    ap.add_argument("ports", nargs="+", help="udp|tcp:<port here>:<port there>")
    a = ap.parse_args()
    keep = []
    for spec in a.ports:
        kind, here, there = spec.split(":")
        if kind == "udp":
            keep.append(await asyncio.get_running_loop().create_datagram_endpoint(
                lambda there=there: Front(a.to, int(there)), local_addr=(a.listen, int(here)),
                family=socket.AF_INET))
        else:
            keep.append(await tcp(a.listen, int(here), a.to, int(there)))
        print(f"{spec}: {a.listen} -> {a.to}", flush=True)
    await asyncio.Event().wait()


asyncio.run(main())
