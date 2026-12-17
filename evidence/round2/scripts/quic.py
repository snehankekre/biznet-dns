# T43/T44 QUIC probes with aioquic (venv only). Certificate verification is off: only "does the QUIC handshake complete" matters.
#   quic.py h3  IP SNI [SNI...]      -> QUIC handshake, ALPN h3, to IP:443 with each SNI
#   quic.py doq IP SNI QNAME         -> DNS-over-QUIC (RFC 9250, ALPN doq) to IP:853, one A query
import asyncio, ssl, sys, time, struct
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
import dns.message, dns.rcode

async def probe(ip, port, sni, alpn, qname=None):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=[alpn], server_name=sni, verify_mode=ssl.CERT_NONE)
    t = time.time()
    try:
        async with asyncio.timeout(6):
            async with connect(ip, port, configuration=cfg, wait_connected=False) as c:
                c.transmit()  # wait_connected=False means connect() did not send the Initial yet
                try: await c.wait_connected()
                except ConnectionError:
                    ev = c._quic._close_event  # who closed and why (peer CONNECTION_CLOSE vs local timeout)
                    return f"FAIL closed after {round((time.time() - t) * 1000)}ms: " + (f"error_code=0x{ev.error_code:x} frame_type={ev.frame_type} reason={ev.reason_phrase!r}" if ev else 'no close event')
                hs = round((time.time() - t) * 1000); out = f"handshake ok {hs}ms alpn={c._quic.tls.alpn_negotiated}"
                if qname:
                    q = dns.message.make_query(qname, 'A'); q.id = 0; w = q.to_wire()
                    r, wr = await c.create_stream(); wr.write(struct.pack('!H', len(w)) + w); wr.write_eof()
                    ln = struct.unpack('!H', await r.readexactly(2))[0]; a = dns.message.from_wire(await r.readexactly(ln))
                    out += f"; {qname} -> {dns.rcode.to_text(a.rcode())} " + ','.join(x.to_text() for rr in a.answer for x in rr)
                return out
    except Exception as e: return f"FAIL {type(e).__name__} {e} after {round((time.time() - t) * 1000)}ms"

mode, ip = sys.argv[1], sys.argv[2]
if mode == 'h3':
    for sni in sys.argv[3:]: print(f"QUIC h3 {ip}:443 SNI={sni}: {asyncio.run(probe(ip, 443, sni, 'h3'))}", flush=True)
else:
    print(f"DoQ {ip}:853 SNI={sys.argv[3]}: {asyncio.run(probe(ip, 853, sys.argv[3], 'doq', sys.argv[4]))}", flush=True)
