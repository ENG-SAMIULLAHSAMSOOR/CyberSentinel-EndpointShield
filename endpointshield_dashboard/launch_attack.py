"""Open the private read-only ATT&CK workspace on an available local port."""
import threading
import webbrowser
from urllib.parse import urlencode
from dashboard_server import Server

def main():
    with Server(0) as server:
        url=f"http://127.0.0.1:{server.server_port}/attack#"+urlencode({"token":server.token,"live":"1"})
        print(f"EndpointShield ATT&CK LIVE workspace ready on port {server.server_port}. Keep terminal open; Ctrl+C exits.",flush=True)
        threading.Timer(.4,lambda:webbrowser.open(url,new=2)).start()
        try:server.serve_forever()
        except KeyboardInterrupt:print("EndpointShield stopped.",flush=True)
if __name__=="__main__":main()
