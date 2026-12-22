"""Decide which addresses may be connected to."""

import ipaddress
import queue
import socket
import threading

# Explicit lists, so the answer does not change with the Python patch release.
_BLOCKED_V4 = tuple(map(ipaddress.ip_network, """
0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15
198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
168.63.129.16/32
""".split()))
# IPv6: only global unicast, minus its special-purpose blocks. This rejects
# loopback, link-local, unique-local, mapped, NAT64 and multicast addresses.
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")
_BLOCKED_V6 = tuple(map(ipaddress.ip_network, ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")))


class Blocked(Exception):
    pass


def is_public(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 4:
        return not any(ip in net for net in _BLOCKED_V4)
    if ip.scope_id is not None:
        return False
    return ip in _GLOBAL_V6 and not any(ip in net for net in _BLOCKED_V6)


class Guard:
    """Resolves names and approves addresses.

    Tests subclass this to reach a server on loopback. The command line has no
    flag, environment variable or config file that selects anything else.
    """

    def allowed(self, address, port):
        return is_public(address)

    def lookup(self, host, port):
        return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]

    def resolve(self, host, port, timeout):
        """Return the addresses for host, all of them checked."""
        answers = queue.Queue()

        def work():
            try:
                answers.put(self.lookup(host, port))
            except Exception as error:
                answers.put(error)

        threading.Thread(target=work, daemon=True).start()
        try:
            found = answers.get(timeout=max(timeout, 0))
        except queue.Empty:
            raise TimeoutError("name lookup timed out") from None
        if isinstance(found, Exception):
            raise OSError("name lookup failed")
        if not found:
            raise OSError("name has no address")
        # One bad answer rejects the name: the others could be a decoy.
        for address in found:
            if not self.allowed(address, port):
                raise Blocked(f"blocked non-public address {address}")
        return list(dict.fromkeys(found))
