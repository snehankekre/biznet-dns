# T12 SNI vs IP: TLS ClientHello with a chosen SNI to a chosen IP; no cert verification, we only care whether the handshake completes
import socket, ssl, sys, time
for spec in sys.argv[1:]:
    ip, port, sni = spec.split(':'); port=int(port); t=time.time(); s=socket.socket(); s.settimeout(5)
    try: s.connect((ip,port))
    except Exception as e: print(f"{ip}:{port} SNI={sni}: TCP fail {type(e).__name__}"); continue
    ctx=ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    try:
        ss=ctx.wrap_socket(s, server_hostname=sni); der=ss.getpeercert(True); ss.close()
        import subprocess; subj=subprocess.run(['openssl','x509','-inform','DER','-noout','-subject'],input=der,capture_output=True).stdout.decode().strip()
        print(f"{ip}:{port} SNI={sni}: TLS handshake completed {(time.time()-t)*1000:.0f}ms, server cert {subj}")
    except Exception as e: print(f"{ip}:{port} SNI={sni}: TLS {type(e).__name__}: {e} after {(time.time()-t)*1000:.0f}ms")
