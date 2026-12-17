# T9 encrypted-DNS matrix: TCP connect + TLS handshake (verified) to each provider IP on 853 and 443
import socket, ssl, time, sys, errno
P = [("AdGuard","dns.adguard-dns.com",["94.140.14.14","94.140.15.15","94.140.14.140","94.140.14.15","185.113.30.30"]),
     ("ControlD","dns.controld.com",["76.76.2.0","76.76.2.2","76.76.10.0"]),
     ("NextDNS","dns.nextdns.io",["45.90.28.0","45.90.30.0"]),
     ("Cloudflare","cloudflare-dns.com",["1.1.1.1","1.0.0.1","1.1.1.2","1.1.1.3"]),
     ("Google","dns.google",["8.8.8.8","8.8.4.4"]),
     ("Quad9","dns.quad9.net",["9.9.9.9","149.112.112.112"]),
     ("Mullvad","dns.mullvad.net",["194.242.2.2"]),
     ("OpenDNS","doh.opendns.com",["208.67.222.222"])]
def probe(ip, port, sni, to=4):
    t = time.time(); s = socket.socket(); s.settimeout(to)
    try: s.connect((ip, port))
    except socket.timeout: return f"TCP TIMEOUT ({to}s, SYN unanswered)"
    except ConnectionRefusedError: return f"TCP RST/refused {(time.time()-t)*1000:.0f}ms"
    except OSError as e: return f"TCP ERR {e.errno} {e.strerror} {(time.time()-t)*1000:.0f}ms"
    ct = (time.time()-t)*1000; ctx = ssl.create_default_context()
    try:
        ss = ctx.wrap_socket(s, server_hostname=sni); c = ss.getpeercert(); ss.close()
        cn = dict(x[0] for x in c['subject']).get('commonName'); return f"TCP ok {ct:.0f}ms, TLS ok {(time.time()-t)*1000:.0f}ms cert CN={cn}"
    except socket.timeout: return f"TCP ok {ct:.0f}ms, TLS TIMEOUT (handshake stalled)"
    except ConnectionResetError: return f"TCP ok {ct:.0f}ms, TLS RST after ClientHello"
    except ssl.SSLCertVerificationError as e: return f"TCP ok {ct:.0f}ms, TLS CERT FAIL: {e.verify_message}"
    except Exception as e: return f"TCP ok {ct:.0f}ms, TLS ERR {type(e).__name__}: {e}"
for name, sni, ips in P:
    for ip in ips:
        for port in (853, 443):
            print(f"{name:10} {ip:16} {port:4} SNI={sni:20} -> {probe(ip, port, sni)}", flush=True)
