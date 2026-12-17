# T13 intermittency: same connect tests every 60 s, N rounds
import socket, time, sys
from datetime import datetime, timezone, timedelta
T = [(ip,p) for ip in ("94.140.14.14","94.140.15.15","94.140.14.140","185.113.30.30","1.1.1.1") for p in (853,443)]
def c(ip,p):
    t=time.time(); s=socket.socket(); s.settimeout(3)
    try: s.connect((ip,p)); r=f"ok{(time.time()-t)*1000:.0f}"
    except socket.timeout: r="TIMEOUT"
    except ConnectionRefusedError: r=f"RST{(time.time()-t)*1000:.0f}"
    except OSError as e: r=f"ERR{e.errno}"
    s.close(); return r
print("time(WITA) " + " ".join(f"{ip}:{p}" for ip,p in T), flush=True)
for i in range(int(sys.argv[1])):
    now=datetime.now(timezone(timedelta(hours=8))).strftime('%H:%M:%S')
    print(now, " ".join(c(ip,p) for ip,p in T), flush=True)
    time.sleep(60)
