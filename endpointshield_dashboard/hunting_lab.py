"""Harmless loopback-only listener for validating live hunting telemetry."""
import os
import socket

def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        print(f"EndpointShield hunt fixture | PID {os.getpid()} | 127.0.0.1:{port}")
        print("In Threat Hunting > Live mode, choose Loopback listeners and search the port.")
        input("Press Enter to close the listener after verifying: ")
    print("Listener closed. Capture again to verify its absence from the current sample.")

if __name__ == "__main__":
    main()
