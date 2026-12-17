# T16 hop locator: send a real DNS query (UDP) or TCP SYN with IP TTL = 1..N; first TTL that gets an answer = hop distance of whatever answers
import socket, struct, random, sys, time
def dnsq(name):
    q = struct.pack('>HHHHHH', random.randint(0,65535), 0x0100, 1,0,0,0)
    return q + b''.join(bytes([len(l)])+l.encode() for l in name.split('.')) + b'\0' + struct.pack('>HH',1,1)
def udp(ip, ttl):
    s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl); s.settimeout(1.5)
    s.sendto(dnsq('example.com'), (ip,53))
    try: s.recvfrom(2048); return True
    except OSError: return False
def tcp(ip, port, ttl):
    s=socket.socket(); s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl); s.settimeout(1.5)
    try: s.connect((ip,port)); return "open"
    except ConnectionRefusedError: return "RST"
    except OSError: return False
    finally: s.close()
for spec in sys.argv[1:]:
    proto, ip, port = spec.split(':'); port=int(port); res=None
    for ttl in range(1, 21):
        r = udp(ip, ttl) if proto=='udp' else tcp(ip, port, ttl)
        if r: res=f"first answer at IP TTL {ttl} ({'DNS reply' if r is True else r})"; break
    print(f"{proto} {ip}:{port}: {res or 'no answer up to TTL 20'}", flush=True)
