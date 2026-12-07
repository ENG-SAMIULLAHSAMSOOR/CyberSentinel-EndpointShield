"""Benign live validation: one Python process and loopback-only TCP listener."""
import os
import socket

def main():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1",0))
        s.listen(1)
        print(f"TIMELINE LAB | PID {os.getpid()} | Loopback port {s.getsockname()[1]}")
        print("Capture the Attack Timeline now. Search the printed PID or port.")
        input("Press Enter to close this listener and exit the fixture: ")
    print("Capture again to compare current observations.")
if __name__=="__main__":
    main()
