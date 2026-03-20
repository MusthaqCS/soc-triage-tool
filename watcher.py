import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import subprocess

class LogHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if "auth.log" in event.src_path or "syslog.log" in event.src_path:
            print(f"[!] Log file changed: {event.src_path}")
            print("[*] Running triage...")
            subprocess.run(["python3", "main.py"])

if __name__ == "__main__":
    print("""
╔══════════════════════════════════════╗
║   SOC Real-Time Log Monitor Active   ║
║        by Musthaq Rasooldeen         ║
╚══════════════════════════════════════╝
    """)
    print("[*] Watching logs/ directory for changes...")
    observer = Observer()
    observer.schedule(LogHandler(), path="logs/", recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(5)
    except KeyboardInterrupt:
        observer.stop()
        print("\n[!] Monitor stopped.")
    observer.join()
