import subprocess
import os
import threading
from client import ClientSession
from config import PROJECT_DIR


def run_docker(*args):
    try:
        subprocess.run(["docker", "compose", *args], cwd=PROJECT_DIR, check=True)
        return True
    except FileNotFoundError:
        print("Docker was not found. Start Docker in Ubuntu first.")
    except subprocess.CalledProcessError:
        print("Docker command failed. Check that Docker Engine is running.")
    return False


def show_menu():
    print("\n=== Secure Client-Server Communication ===")
    print("1. Start Docker server")
    print("2. Register account")
    print("3. Login")
    print("4. Logout")
    print("5. Inbox: pending messages and files")
    print("6. Group chat")
    print("7. Private message")
    print("8. Share file with a user")
    print("9. Download and open received file")
    print("10. Message and file history / search by username")
    print("11. Process and thread activity (PID / PPID / TID)")
    print("12. Server logs / stop Docker server")
    print("0. Exit")


def main():
    server_started = False
    client = None
    while True:
        show_menu()
        choice = input("Select an option: ").strip()

        if choice == "1":
            if server_started:
                print("Docker server is already running.")
            elif run_docker("up", "--build", "-d", "server"):
                server_started = True
                print("Docker server is running on 127.0.0.1:5051.")
        elif choice == "2":
            ClientSession().register()
        elif choice == "3":
            if client is not None and client.connected:
                print("Log out first to change accounts in this terminal.")
            else:
                new_client = ClientSession()
                if new_client.login():
                    client = new_client
        elif choice == "4":
            if client is None:
                print("No client is logged in.")
            else:
                client.logout()
                client = None
                print("Logged out. The Docker server is still running.")
        elif choice in ("5", "6", "7", "8", "9", "10"):
            if client is None or not client.connected:
                print("Log in with option 3 first.")
            elif choice == "5":
                client.show_inbox()
            elif choice == "6":
                client.send_group_message()
            elif choice == "7":
                client.send_private_message()
            elif choice == "8":
                client.send_file()
            elif choice == "9":
                client.receive_file()
            elif choice == "10":
                client.show_history()
        elif choice == "11":
            if client is not None and client.connected:
                client.show_process_activity()
            else:
                print(f"[MAIN] PID={os.getpid()} PPID={os.getppid()} "
                      f"TID={threading.get_native_id()} thread={threading.current_thread().name}")
            if server_started:
                print("\n[SERVER] Recent process/thread activity from Docker:")
                run_docker("logs", "--tail=20", "server")
            else:
                print("Start the Docker server with option 1 to view server activity.")
        elif choice == "12":
            if not server_started:
                print("Start the Docker server with option 1 first.")
                continue
            print("Recent Docker server activity:")
            run_docker("logs", "--tail=20", "server")
            if input("Stop Docker server? [y/N]: ").strip().lower() == "y":
                if client is not None:
                    client.logout()
                    client = None
                if run_docker("down"):
                    server_started = False
        elif choice == "0":
            break
        else:
            print("Choose one of the listed menu options.")

    if client is not None:
        client.logout()
    if server_started:
        run_docker("down")


if __name__ == "__main__":
    main()
