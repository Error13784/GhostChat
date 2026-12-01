import os
import sys
import time
import socket
import threading
import json
import shutil
import base64
import hashlib
import shlex
import tempfile
import subprocess
try:
    import readline
except ImportError:
    pass # Readline not available on some platforms
import socks  # pysocks
from stem.control import Controller
from stem.process import launch_tor_with_config
import gnupg
from colorama import init, Fore, Style

# Initialize colorama
init(autoreset=True)

# Configuration
DATA_DIR = os.path.join(os.getcwd(), "ghostchat_data")
TOR_DIR = os.path.join(DATA_DIR, "tor")
I2P_DIR = os.path.join(DATA_DIR, "i2p")
GPG_DIR = os.path.join(DATA_DIR, "gpg")
FRIENDS_FILE = os.path.join(DATA_DIR, "friends.json")
GROUPS_FILE = os.path.join(DATA_DIR, "groups.json")
CONFIG_FILE = os.path.join(DATA_DIR, "config.json")
I2P_KEY_FILE = os.path.join(I2P_DIR, "destination.json")
TOR_SOCKS_PORT = 9050
TOR_CONTROL_PORT = 9051
I2P_SOCKS_PORT = 4447
I2P_SAM_PORT = 7656
I2P_TIMEOUT = 60
APP_PORT = 13337  # Local port for the app to listen on
ONION_PORT = 80   # Port exposed on the onion address
DISCOVERY_PORT = 13338 # UDP Port for local scanning

# Ensure directories exist
os.makedirs(TOR_DIR, exist_ok=True)
os.makedirs(I2P_DIR, exist_ok=True)
os.makedirs(GPG_DIR, exist_ok=True)
os.chmod(GPG_DIR, 0o700)

class GhostChat:
    def __init__(self):
        # Preserve original socket before anything else
        self.original_socket = socket.socket

        # Setup colors first
        self.config = self.load_config()
        self._set_colors()
        
        # Check dependencies and find binaries
        self.gpg_path = self._find_gpg_executable()
        self.tor_path = self._find_tor_executable()
        self.i2p_path = self._find_i2pd_executable()
        self.check_dependencies()

        # Initialize GPG with explicit path
        self.gpg = gnupg.GPG(gnupghome=GPG_DIR, gpgbinary=self.gpg_path)
        
        self.tor_process = None
        self.controller = None
        self.onion_address = None
        self.tor_socks_port = TOR_SOCKS_PORT
        self.tor_control_port = TOR_CONTROL_PORT
        self.tor_ready = False
        self.app_port = self._find_free_port(APP_PORT)

        self.i2p_process = None
        self.i2p_address = None
        self.i2p_session_id = None
        self.i2p_sam_sock = None
        self.i2p_ready = False
        self.i2p_socks_available = False
        self.i2p_lock = threading.Lock()

        self.friends = self.load_friends()
        self.groups = self.load_groups()
        self.my_fingerprint = None
        self.current_chat = None
        self.current_group = None
        self.nearby_peers = {} # For /scan
        
        # Setup GPG
        self.setup_gpg()

    def check_dependencies(self):
        missing = []
        if not self.gpg_path:
            missing.append("gnupg (gpg or gpg2)")
        net_mode = self.config.get("network", "tor")
        if net_mode == "tor" and not self.tor_path:
            missing.append("tor")
        elif net_mode == "both" and not self.tor_path:
            print(f"{self.colors['warn']}[!] 'tor' executable not found. Running in 'both' mode with I2P only unless Tor is installed.")
        
        if missing:
            print(f"{self.colors['error']}[!] Missing required system dependencies: {', '.join(missing)}")
            print(f"{self.colors['info']}[*] Installation tips:")
            print(f"    - Fedora/RHEL: sudo dnf install gpg tor")
            print(f"    - Debian/Ubuntu: sudo apt install gnupg tor")
            print(f"    - Arch Linux: sudo pacman -S gnupg tor")
            print(f"    - macOS: brew install gnupg tor")
            sys.exit(1)

    def _find_gpg_executable(self):
        for cmd in ["gpg2", "gpg"]:
            path = shutil.which(cmd)
            if path:
                return path
        common_paths = ["/usr/bin/gpg", "/usr/bin/gpg2", "/usr/local/bin/gpg", "/opt/homebrew/bin/gpg"]
        for path in common_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path
        return None

    def _find_tor_executable(self):
        tor_path = shutil.which("tor")
        if tor_path:
            return tor_path
        common_paths = [
            "/usr/bin/tor",
            "/usr/sbin/tor", 
            "/usr/local/bin/tor", 
            "/opt/homebrew/bin/tor",
            "/data/data/com.termux/files/usr/bin/tor"
        ]
        for path in common_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path
        return None

    def _find_i2pd_executable(self):
        i2p_path = shutil.which("i2pd")
        if i2p_path:
            return i2p_path
        common_paths = [
            "/usr/bin/i2pd",
            "/usr/sbin/i2pd",
            "/usr/local/bin/i2pd",
            "/opt/homebrew/bin/i2pd",
            "/data/data/com.termux/files/usr/bin/i2pd"
        ]
        for path in common_paths:
            if os.path.exists(path) and os.access(path, os.X_OK):
                return path
        return None

    def _is_port_open(self, port):
        s = self.original_socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            return s.connect_ex(('127.0.0.1', port)) == 0
        except Exception:
            return False
        finally:
            s.close()

    def _find_free_port(self, preferred, exclude=None):
        exclude = exclude or set()
        if preferred not in exclude and not self._is_port_open(preferred):
            s = self.original_socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(('127.0.0.1', preferred))
                return preferred
            except OSError:
                pass
            finally:
                s.close()
        while True:
            s = self.original_socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(('127.0.0.1', 0))
                port = s.getsockname()[1]
                if port not in exclude:
                    return port
            finally:
                s.close()

    def _is_i2p_addr(self, addr):
        return bool(addr and addr.strip().lower().endswith(".i2p"))

    def _is_onion_addr(self, addr):
        return bool(addr and addr.strip().lower().endswith(".onion"))

    def _get_friend_addresses(self, f_data):
        onion = f_data.get('onion')
        i2p = f_data.get('i2p')
        if onion and self._is_i2p_addr(onion) and not i2p:
            i2p = onion
            onion = None
        return onion, i2p

    def _set_colors(self):
        self.colors = {
            "prompt": self.config.get("colors", {}).get("prompt", Fore.BLUE),
            "msg_sender": self.config.get("colors", {}).get("msg_sender", Fore.MAGENTA),
            "msg_text": self.config.get("colors", {}).get("msg_text", Fore.WHITE),
            "info": self.config.get("colors", {}).get("info", Fore.CYAN),
            "success": self.config.get("colors", {}).get("success", Fore.GREEN),
            "warn": self.config.get("colors", {}).get("warn", Fore.YELLOW),
            "error": self.config.get("colors", {}).get("error", Fore.RED),
        }

    def load_config(self):
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r') as f:
                return json.load(f)
        return {"username": "Ghost", "colors": {}, "network": "tor", "bridge": None}

    def save_config(self):
        with open(CONFIG_FILE, 'w') as f:
            json.dump(self.config, f, indent=4)

    def load_friends(self):
        if os.path.exists(FRIENDS_FILE):
            with open(FRIENDS_FILE, 'r') as f:
                return json.load(f)
        return {}

    def save_friends(self):
        with open(FRIENDS_FILE, 'w') as f:
            json.dump(self.friends, f, indent=4)

    def load_groups(self):
        if os.path.exists(GROUPS_FILE):
            with open(GROUPS_FILE, 'r') as f:
                return json.load(f)
        return {}

    def save_groups(self):
        with open(GROUPS_FILE, 'w') as f:
            json.dump(self.groups, f, indent=4)

    def play_notification(self):
        print("\a", end="", flush=True) # Bell character
        try:
            if sys.platform == "linux":
                if shutil.which("paplay"):
                    subprocess.Popen(["paplay", "/usr/share/sounds/freedesktop/stereo/message.oga"], stderr=subprocess.DEVNULL)
                elif shutil.which("aplay"):
                    pass
        except:
            pass

    def start_discovery(self):
        def _discovery_loop():
            s = self.original_socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                s.bind(('', DISCOVERY_PORT))
            except:
                return 
            while True:
                data, addr = s.recvfrom(1024)
                try:
                    payload = json.loads(data.decode())
                    if payload.get('type') == 'ghost_hello':
                        peer_info = {
                            'name': payload.get('u'),
                            'onion': payload.get('o'),
                            'i2p': payload.get('i2p'),
                            'last_seen': time.time()
                        }
                        self.nearby_peers[addr[0]] = peer_info
                    elif payload.get('type') == 'ghost_ping':
                        self._broadcast_presence()
                except:
                    pass

        threading.Thread(target=_discovery_loop, daemon=True).start()
        def _heartbeat():
            while True:
                self._broadcast_presence()
                time.sleep(60)
        threading.Thread(target=_heartbeat, daemon=True).start()

    def _broadcast_presence(self):
        if not self.onion_address and not self.i2p_address:
            return
        try:
            s = self.original_socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            msg = json.dumps({
                'type': 'ghost_hello',
                'u': self.config.get('username', 'Ghost'),
                'o': self.onion_address,
                'i2p': self.i2p_address
            })
            s.sendto(msg.encode(), ('<broadcast>', DISCOVERY_PORT))
            s.close()
        except:
            pass

    def scan_area(self):
        print(f"{self.colors['warn']}[*] Scanning local network for GhostChat peers...")
        try:
            s = self.original_socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            msg = json.dumps({'type': 'ghost_ping'})
            s.sendto(msg.encode(), ('<broadcast>', DISCOVERY_PORT))
            s.close()
        except:
            pass
        
        time.sleep(2) 
        if not self.nearby_peers:
            print(f"{self.colors['error']}[!] No local peers found.")
        else:
            print(f"{self.colors['info']}Local Peers Found:")
            for ip, info in self.nearby_peers.items():
                addrs = []
                if info.get('onion'):
                    addrs.append(info['onion'])
                if info.get('i2p'):
                    addrs.append(info['i2p'])
                addr_str = " | ".join(addrs) if addrs else "Unknown"
                print(f"  - {info['name']} at {addr_str} (IP: {ip})")

    def _handle_client(self, conn):
        try:
            data = b""
            while True:
                chunk = conn.recv(16384)
                if not chunk:
                    break
                data += chunk
            
            if not data:
                return

            decrypted = self.gpg.decrypt(data.decode('utf-8', errors='ignore'))
            
            if decrypted.ok:
                self.play_notification()
                try:
                    payload = json.loads(decrypted.data.decode())
                    msg_text = payload.get('m', '')
                    sender_defined_username = payload.get('u', 'Ghost')
                    image_data = payload.get('i', None)
                    group_id = payload.get('g', None)
                    sender_onion = payload.get('o', None)
                    sender_i2p = payload.get('i2p', None)
                except:
                    msg_text = decrypted.data.decode()
                    sender_defined_username = "Unknown"
                    image_data = None
                    group_id = None
                    sender_onion = None
                    sender_i2p = None

                sender_name = "Unknown"
                if decrypted.fingerprint:
                    for name, f_data in self.friends.items():
                        if f_data['fingerprint'] == decrypted.fingerprint:
                            sender_name = name
                            updated = False
                            # Auto-update onion / i2p addresses if they changed or were learned
                            if sender_onion and f_data.get('onion') != sender_onion:
                                self.friends[name]['onion'] = sender_onion
                                updated = True
                                print(f"{self.colors['success']}\n[*] Updated onion address for {name} automatically!")
                            if sender_i2p and f_data.get('i2p') != sender_i2p:
                                self.friends[name]['i2p'] = sender_i2p
                                updated = True
                                print(f"{self.colors['success']}\n[*] Updated I2P address for {name} automatically!")
                            if updated:
                                self.save_friends()
                            break
                    
                    if sender_name == "Unknown":
                        display_name = f"ID:{decrypted.fingerprint}"
                        if sender_onion or sender_i2p:
                            print(f"{self.colors['warn']}\n[*] Message from unknown ID: {decrypted.fingerprint}")
                            if sender_onion:
                                print(f"[*] Sender's Onion: {sender_onion}")
                            if sender_i2p:
                                print(f"[*] Sender's I2P: {sender_i2p}")
                    else:
                        display_name = f"{sender_name} ({decrypted.fingerprint[-8:]})"
                else:
                    display_name = "Unsigned Message"

                prefix = ""
                if group_id:
                    prefix = f"{Fore.YELLOW}[Group: {group_id}] "
                
                print(f"\n{prefix}{self.colors['msg_sender']}[{display_name}] <{sender_defined_username}> {self.colors['msg_text']}{msg_text}")
                
                if image_data:
                    try:
                        img_bytes = base64.b64decode(image_data)
                        fd, path = tempfile.mkstemp(suffix=".png")
                        with os.fdopen(fd, 'wb') as tmp:
                            tmp.write(img_bytes)
                        print(f"{self.colors['success']}[+] Received an image! Saved to: {path}")
                        if shutil.which("xdg-open"):
                            subprocess.Popen(["xdg-open", path], stderr=subprocess.DEVNULL)
                    except Exception as ie:
                        print(f"{self.colors['error']}[!] Failed to decode image: {ie}")

                prompt_prefix = ""
                if self.current_group:
                    prompt_prefix = f"{Fore.YELLOW}[Group: {self.current_group}] "
                elif self.current_chat:
                    prompt_prefix = f"{Fore.GREEN}[Chat: {self.current_chat}] "
                print(f"{prompt_prefix}{self.colors['prompt']}ghostchat> {Style.RESET_ALL}", end="", flush=True)
            else:
                print(f"\n{self.colors['error']}[!] Received a message but could not decrypt it.")
                print(f"{self.colors['error']}[!] GPG Status: {decrypted.status}")
                if "no secret key" in decrypted.stderr.lower():
                    print(f"{self.colors['info']}[*] This means the sender is using a public key you don't have the private key for.")
                
                prompt_prefix = ""
                if self.current_group:
                    prompt_prefix = f"{Fore.YELLOW}[Group: {self.current_group}] "
                elif self.current_chat:
                    prompt_prefix = f"{Fore.GREEN}[Chat: {self.current_chat}] "
                print(f"{prompt_prefix}{self.colors['prompt']}ghostchat> {Style.RESET_ALL}", end="", flush=True)

        except Exception as e:
            pass
        finally:
            conn.close()

    def send_message(self, target, msg, image_path=None, group_id=None):
        targets = []
        if group_id:
            if group_id in self.groups:
                for member_name in self.groups[group_id]['members']:
                    if member_name in self.friends:
                        f_info = self.friends[member_name].copy()
                        f_info['name'] = member_name
                        targets.append(f_info)
            else:
                print(f"{self.colors['error']}[!] Group '{group_id}' not found.")
                return
        elif target in self.friends:
            f_info = self.friends[target].copy()
            f_info['name'] = target
            targets.append(f_info)
        elif target:
            if self._is_i2p_addr(target):
                targets.append({'onion': None, 'i2p': target, 'fingerprint': None, 'name': target})
            else:
                targets.append({'onion': target, 'i2p': None, 'fingerprint': None, 'name': target})
        else:
            return

        image_b64 = None
        if image_path and os.path.exists(image_path):
            with open(image_path, "rb") as image_file:
                image_b64 = base64.b64encode(image_file.read()).decode('utf-8')

        net_mode = self.config.get('network', 'tor')

        for friend_data in targets:
            onion, i2p_addr = self._get_friend_addresses(friend_data)
            fingerprint = friend_data.get('fingerprint')
            name = friend_data.get('name', onion or i2p_addr)

            if not fingerprint:
                for f_name, f_data in self.friends.items():
                    f_onion, f_i2p = self._get_friend_addresses(f_data)
                    if (onion and f_onion == onion) or (i2p_addr and f_i2p == i2p_addr):
                        fingerprint = f_data['fingerprint']
                        break
            
            # Allow self-send if it matches our own onion or i2p address
            if not fingerprint and ((onion and onion == self.onion_address) or (i2p_addr and i2p_addr == self.i2p_address)):
                fingerprint = self.my_fingerprint

            if not fingerprint:
                print(f"{self.colors['error']}[!] No key found for {name}. Add them as a friend first.")
                continue

            payload = json.dumps({
                "u": self.config.get("username", "Ghost"),
                "m": msg,
                "i": image_b64,
                "g": group_id,
                "o": self.onion_address,
                "i2p": self.i2p_address
            })

            encrypted = self.gpg.encrypt(payload, fingerprint, sign=self.my_fingerprint, always_trust=True)
            if not encrypted.ok:
                print(f"{self.colors['error']}[!] Encryption failed for {name}: {encrypted.status}")
                continue

            encrypted_bytes = str(encrypted).encode('utf-8')
            success = False

            def _try_send_tor(dest_onion):
                s = None
                try:
                    s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
                    s.set_proxy(socks.SOCKS5, "127.0.0.1", self.tor_socks_port)
                    s.settimeout(30)
                    s.connect((dest_onion, ONION_PORT))
                    s.sendall(encrypted_bytes)
                    print(f"{self.colors['success']}[+] Sent to {name} via Tor!")
                    return True
                except Exception as e:
                    if "timed out" in str(e).lower():
                        print(f"{self.colors['error']}[!] Timeout connecting to {name} via Tor. Friend might be offline or circuit failed.")
                    else:
                        print(f"{self.colors['error']}[!] Connection failed to {name} via Tor: {e}")
                    return False
                finally:
                    if s:
                        try:
                            s.close()
                        except Exception:
                            pass

            def _try_send_i2p(dest_i2p):
                s = None
                try:
                    if self.i2p_ready and self.i2p_session_id:
                        s = self._sam_connect(timeout=I2P_TIMEOUT)
                        full_dest = dest_i2p
                        if self._is_i2p_addr(dest_i2p):
                            s.sendall(f"NAMING LOOKUP NAME={dest_i2p}\n".encode("utf-8"))
                            lookup_line = self._sam_readline(s)
                            lookup = self._sam_parse_reply(lookup_line)
                            if lookup.get("RESULT") != "OK" or not lookup.get("VALUE"):
                                err_res = lookup.get("RESULT", "ERROR")
                                err_msg = lookup.get("MESSAGE", dest_i2p)
                                raise RuntimeError(f"I2P lookup failed ({err_res}): {err_msg}")
                            full_dest = lookup["VALUE"]
                        s.sendall(f"STREAM CONNECT ID={self.i2p_session_id} DESTINATION={full_dest} SILENT=false\n".encode("utf-8"))
                        conn_line = self._sam_readline(s)
                        conn_reply = self._sam_parse_reply(conn_line)
                        if conn_reply.get("RESULT") != "OK":
                            err_res = conn_reply.get("RESULT", "ERROR")
                            err_msg = conn_reply.get("MESSAGE", conn_line)
                            raise RuntimeError(f"I2P stream connect failed ({err_res}): {err_msg}")
                        s.sendall(encrypted_bytes)
                        print(f"{self.colors['success']}[+] Sent to {name} via I2P (SAM)!")
                        return True
                    elif self.i2p_socks_available or self._is_port_open(I2P_SOCKS_PORT):
                        s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
                        s.set_proxy(socks.SOCKS5, "127.0.0.1", I2P_SOCKS_PORT)
                        s.settimeout(I2P_TIMEOUT)
                        s.connect((dest_i2p, ONION_PORT))
                        s.sendall(encrypted_bytes)
                        print(f"{self.colors['success']}[+] Sent to {name} via I2P (SOCKS5)!")
                        return True
                    else:
                        print(f"{self.colors['error']}[!] I2P is not running (SAM {I2P_SAM_PORT} and SOCKS5 {I2P_SOCKS_PORT} unavailable).")
                        return False
                except Exception as e:
                    if "timed out" in str(e).lower():
                        print(f"{self.colors['error']}[!] Timeout connecting to {name} via I2P. Friend might be offline or tunnels are still building.")
                    else:
                        print(f"{self.colors['error']}[!] Connection failed to {name} via I2P: {e}")
                    return False
                finally:
                    if s:
                        try:
                            s.close()
                        except Exception:
                            pass

            if net_mode in ['tor', 'both']:
                if onion and self.tor_ready:
                    try:
                        if _try_send_tor(onion):
                            success = True
                    except KeyboardInterrupt:
                        print(f"\n{self.colors['warn']}[!] Sending cancelled by user.")
                        return
                elif net_mode == 'tor':
                    if not onion:
                        print(f"{self.colors['error']}[!] No Tor (.onion) address saved for {name}.")
                    elif not self.tor_ready:
                        print(f"{self.colors['error']}[!] Tor is not running. Use /network tor or /status to check.")
            
            if not success and net_mode in ['i2p', 'both']:
                if i2p_addr:
                    try:
                        if _try_send_i2p(i2p_addr):
                            success = True
                    except KeyboardInterrupt:
                        print(f"\n{self.colors['warn']}[!] Sending cancelled by user.")
                        return
                elif net_mode == 'i2p' or not onion:
                    print(f"{self.colors['error']}[!] No I2P (.b32.i2p) address saved for {name}.")

            if not success:
                print(f"{self.colors['error']}[!] Failed to send to {name}")

    def setup_gpg(self):
        keys = self.gpg.list_keys(secret=True)
        if not keys:
            print(f"{self.colors['warn']}[*] Generating new GPG keypair for GhostChat... This may take a moment.")
            input_data = self.gpg.gen_key_input(
                key_type="RSA",
                key_length=2048,
                name_real="GhostChat User",
                name_email="ghost@chat.local",
                no_protection=True
            )
            key = self.gpg.gen_key(input_data)
            if not key.fingerprint:
                print(f"{self.colors['error']}[!] GPG Key generation failed!")
                print(f"{self.colors['error']}    Status: {key.status}")
                print(f"{self.colors['error']}    Stderr: {key.stderr}")
                if "keybox" in (key.stderr or "").lower():
                    print(f"{self.colors['info']}[*] Tip: On Fedora, try running 'gpgconf --kill keyboxd' and try again.")
                sys.exit(1)
            self.my_fingerprint = key.fingerprint
            print(f"{self.colors['success']}[+] Key generated: {self.my_fingerprint}")
        else:
            self.my_fingerprint = keys[0]['fingerprint']
            print(f"{self.colors['success']}[+] Loaded existing key: {self.my_fingerprint}")

    def start_tor(self, exit_on_fail=True):
        if self.tor_ready:
            return True
        print(f"{self.colors['warn']}[*] Launching Tor... (This can take a minute)")
        if not self.tor_path:
            print(f"{self.colors['error']}[!] 'tor' executable not found.")
            if exit_on_fail:
                sys.exit(1)
            return False

        self.tor_socks_port = self._find_free_port(TOR_SOCKS_PORT, exclude={self.app_port})
        self.tor_control_port = self._find_free_port(TOR_CONTROL_PORT, exclude={self.app_port, self.tor_socks_port})
        if self.tor_socks_port != TOR_SOCKS_PORT or self.tor_control_port != TOR_CONTROL_PORT:
            print(f"{self.colors['info']}[*] Default Tor ports busy; using SocksPort {self.tor_socks_port}, ControlPort {self.tor_control_port}.")

        tor_config = {
            'SocksPort': str(self.tor_socks_port),
            'ControlPort': str(self.tor_control_port),
            'DataDirectory': TOR_DIR,
            'HiddenServiceDir': os.path.join(TOR_DIR, 'hs'),
            'HiddenServicePort': f'{ONION_PORT} 127.0.0.1:{self.app_port}',
        }
        
        if self.config.get('bridge'):
            print(f"{self.colors['info']}[*] Using Bridge: {self.config['bridge'][:20]}...")
            tor_config['UseBridges'] = '1'
            tor_config['Bridge'] = self.config['bridge']
            if 'obfs4' in self.config['bridge']:
                obfs4_path = shutil.which('obfs4proxy') or '/usr/bin/obfs4proxy'
                if os.path.exists(obfs4_path):
                    tor_config['ClientTransportPlugin'] = f'obfs4 exec {obfs4_path}'
                else:
                    print(f"{self.colors['error']}[!] obfs4proxy not found. obfs4 bridges might not work.")

        try:
            self.tor_process = launch_tor_with_config(
                config=tor_config,
                tor_cmd=self.tor_path,
                take_ownership=True,
                timeout=600, # 10 minute timeout for Termux
                init_msg_handler=lambda line: print(f"{Fore.CYAN}[Tor] {line}") if "Bootstrapped" in line else None,
            )
        except Exception as e:
            print(f"{self.colors['error']}[!] Failed to launch Tor: {e}")
            if exit_on_fail:
                sys.exit(1)
            return False

        try:
            self.controller = Controller.from_port(port=self.tor_control_port)
            self.controller.authenticate()
            hs_dir = os.path.join(TOR_DIR, 'hs', 'hostname')
            while not os.path.exists(hs_dir):
                time.sleep(1)
            with open(hs_dir, 'r') as f:
                self.onion_address = f.read().strip()
            self.tor_ready = True
            print(f"{self.colors['success']}[+] Tor Ready!")
            print(f"{self.colors['success']}[+] My Onion Address: {Fore.WHITE}{self.onion_address}")
            return True
        except Exception as e:
            print(f"{self.colors['error']}[!] Error connecting to Tor controller: {e}")
            if exit_on_fail:
                self.stop()
                sys.exit(1)
            return False

    def _i2p_dest_to_b32(self, pub_dest):
        std_b64 = pub_dest.strip().replace("-", "+").replace("~", "/")
        std_b64 += "=" * (-len(std_b64) % 4)
        raw = base64.b64decode(std_b64)
        b32 = base64.b32encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=").lower()
        return f"{b32}.b32.i2p"

    def _sam_readline(self, sock, max_len=65536):
        buf = bytearray()
        while len(buf) < max_len:
            chunk = sock.recv(1)
            if not chunk:
                break
            if chunk == b"\n":
                return buf.decode("utf-8", errors="replace").strip()
            if chunk != b"\r":
                buf.extend(chunk)
        if not buf:
            return ""
        return buf.decode("utf-8", errors="replace").strip()

    def _sam_parse_reply(self, line):
        parsed = {}
        if not line:
            return parsed
        try:
            tokens = shlex.split(line)
        except ValueError:
            tokens = line.split()
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                parsed[k] = v
        return parsed

    def _sam_connect(self, timeout=30):
        s = self.original_socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(("127.0.0.1", I2P_SAM_PORT))
        s.sendall(b"HELLO VERSION MIN=3.0 MAX=3.3\n")
        reply_line = self._sam_readline(s)
        reply = self._sam_parse_reply(reply_line)
        if reply.get("RESULT") != "OK":
            s.close()
            raise RuntimeError(f"SAM HELLO failed: {reply_line}")
        return s

    def _load_or_create_i2p_keys(self):
        if os.path.exists(I2P_KEY_FILE):
            with open(I2P_KEY_FILE, "r") as f:
                data = json.load(f)
            if data.get("pub") and data.get("priv"):
                return data["pub"], data["priv"]

        s = self._sam_connect(timeout=30)
        try:
            s.sendall(b"DEST GENERATE SIGNATURE_TYPE=7\n")
            line = self._sam_readline(s)
            reply = self._sam_parse_reply(line)
            if not reply.get("PUB") or not reply.get("PRIV"):
                s.sendall(b"DEST GENERATE\n")
                line = self._sam_readline(s)
                reply = self._sam_parse_reply(line)
            pub = reply.get("PUB")
            priv = reply.get("PRIV")
            if not pub or not priv:
                raise RuntimeError(f"SAM DEST GENERATE failed: {line}")
        finally:
            s.close()

        with open(I2P_KEY_FILE, "w") as f:
            json.dump({"pub": pub, "priv": priv}, f, indent=4)
        os.chmod(I2P_KEY_FILE, 0o600)
        return pub, priv

    def start_i2p(self):
        with self.i2p_lock:
            if self.i2p_ready:
                return True

            print(f"{self.colors['warn']}[*] Initializing I2P...")
            sam_open = self._is_port_open(I2P_SAM_PORT)
            socks_open = self._is_port_open(I2P_SOCKS_PORT)

            if not sam_open and not socks_open:
                if self.i2p_path:
                    print(f"{self.colors['info']}[*] Starting managed i2pd (SAM:{I2P_SAM_PORT}, SOCKS:{I2P_SOCKS_PORT})...")
                    log_path = os.path.join(I2P_DIR, "i2pd.log")
                    self._i2p_log_file = open(log_path, "ab")
                    cmd = [
                        self.i2p_path,
                        f"--datadir={I2P_DIR}",
                        "--sam.enabled=true",
                        "--sam.address=127.0.0.1",
                        f"--sam.port={I2P_SAM_PORT}",
                        "--socksproxy.enabled=true",
                        "--socksproxy.address=127.0.0.1",
                        f"--socksproxy.port={I2P_SOCKS_PORT}",
                        "--http.enabled=false",
                        "--httpproxy.enabled=false",
                    ]
                    try:
                        self.i2p_process = subprocess.Popen(
                            cmd,
                            stdout=self._i2p_log_file,
                            stderr=subprocess.STDOUT,
                        )
                    except Exception as e:
                        print(f"{self.colors['error']}[!] Failed to launch i2pd: {e}")
                        return False

                    deadline = time.time() + 30
                    while time.time() < deadline:
                        if self.i2p_process.poll() is not None:
                            print(f"{self.colors['error']}[!] i2pd exited unexpectedly. Check {log_path}")
                            return False
                        if self._is_port_open(I2P_SAM_PORT):
                            sam_open = True
                            break
                        time.sleep(0.5)
                    socks_open = self._is_port_open(I2P_SOCKS_PORT)
                else:
                    print(f"{self.colors['error']}[!] I2P router not running (SAM {I2P_SAM_PORT} / SOCKS5 {I2P_SOCKS_PORT} closed) and 'i2pd' executable not found.")
                    print(f"{self.colors['info']}[*] Install/start i2pd (e.g. 'sudo apt install i2pd' or 'pkg install i2pd') with sam.enabled=true.")
                    return False

            self.i2p_socks_available = socks_open
            if not sam_open:
                if socks_open:
                    print(f"{self.colors['warn']}[!] I2P SOCKS5 ({I2P_SOCKS_PORT}) is open, but SAM ({I2P_SAM_PORT}) is disabled.")
                    print(f"{self.colors['warn']}[!] Outbound I2P works, but receiving I2P messages & auto .b32.i2p require sam.enabled = true in i2pd.conf.")
                    return True
                print(f"{self.colors['error']}[!] I2P SAM port {I2P_SAM_PORT} did not become ready.")
                return False

            try:
                pub, priv = self._load_or_create_i2p_keys()
                self.i2p_address = self._i2p_dest_to_b32(pub)
                session_id = f"ghostchat-{os.getpid()}-{os.urandom(4).hex()}"
                sam_sock = self._sam_connect(timeout=30)
                sam_sock.sendall(f"SESSION CREATE STYLE=STREAM ID={session_id} DESTINATION={priv}\n".encode("utf-8"))
                line = self._sam_readline(sam_sock)
                reply = self._sam_parse_reply(line)
                if reply.get("RESULT") != "OK":
                    sam_sock.close()
                    raise RuntimeError(f"SAM SESSION CREATE failed: {line}")

                self.i2p_sam_sock = sam_sock
                self.i2p_session_id = session_id
                self.i2p_ready = True
                threading.Thread(target=self._i2p_listen_loop, daemon=True).start()
                print(f"{self.colors['success']}[+] I2P Ready!")
                print(f"{self.colors['success']}[+] My I2P Address: {Fore.WHITE}{self.i2p_address}")
                return True
            except Exception as e:
                print(f"{self.colors['error']}[!] Failed to initialize I2P SAM session: {e}")
                return False

    def _i2p_listen_loop(self):
        while self.i2p_ready:
            acc_sock = None
            try:
                acc_sock = self._sam_connect(timeout=30)
                acc_sock.sendall(f"STREAM ACCEPT ID={self.i2p_session_id} SILENT=false\n".encode("utf-8"))
                status_line = self._sam_readline(acc_sock)
                status = self._sam_parse_reply(status_line)
                if status.get("RESULT") != "OK":
                    acc_sock.close()
                    time.sleep(1)
                    continue
                acc_sock.settimeout(None)
                peer_line = self._sam_readline(acc_sock)
                if not peer_line:
                    acc_sock.close()
                    continue
                threading.Thread(target=self._handle_client, args=(acc_sock,), daemon=True).start()
            except Exception:
                if acc_sock:
                    try:
                        acc_sock.close()
                    except Exception:
                        pass
                if not self.i2p_ready:
                    break
                time.sleep(1)

    def start_listener(self):
        server_thread = threading.Thread(target=self._listen_loop, daemon=True)
        server_thread.start()

    def _listen_loop(self):
        s = self.original_socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', self.app_port))
        s.listen(5)
        while True:
            conn, addr = s.accept()
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def import_key(self, path):
        if not os.path.exists(path):
            script_dir = os.path.dirname(os.path.abspath(__file__))
            alt_path = os.path.join(script_dir, path)
            if os.path.exists(alt_path):
                path = alt_path
            else:
                return None
        with open(path, 'r') as f:
            key_data = f.read()
        import_result = self.gpg.import_keys(key_data)
        if import_result.fingerprints:
            return import_result.fingerprints[0]
        scan = self.gpg.scan_keys(key_data)
        return scan[0]['fingerprint'] if scan else None

    def show_help(self):
        c1, c2, reset = Fore.CYAN, Fore.WHITE, Style.RESET_ALL
        print(f"\n{self.colors['info']}┌──────────────────────────────────────────────────────────┐")
        print(f"{self.colors['info']}│ {Style.BRIGHT}GHOSTCHAT COMMANDS{Style.NORMAL}                                       │")
        print(f"{self.colors['info']}├──────────────────────────────────────────────────────────┤")
        print(f"{self.colors['info']}│ {Style.BRIGHT}ACCOUNT & NETWORK{Style.NORMAL}                                        │")
        print(f"{self.colors['info']}│  {c1}/myinfo{c2}           - Show your addresses and GPG key      │")
        print(f"{self.colors['info']}│  {c1}/setname <name>{c2}   - Change your display username         │")
        print(f"{self.colors['info']}│  {c1}/network <mode>{c2}   - Switch network (tor, i2p, both)      │")
        print(f"{self.colors['info']}│  {c1}/bridge <line>{c2}    - Use a Tor Bridge (bypass VPN block)  │")
        print(f"{self.colors['info']}│  {c1}/status{c2}           - Check Tor & I2P connection status    │")
        print(f"{self.colors['info']}│  {c1}/colors{c2}           - Customize your chat colors           │")
        print(f"{self.colors['info']}│  {c1}/clear{c2}            - Clear the terminal screen            │")
        print(f"{self.colors['info']}│  {c1}/quit{c2}             - Exit GhostChat                       │")
        print(f"{self.colors['info']}│                                                          │")
        print(f"{self.colors['info']}│ {Style.BRIGHT}SOCIAL & DISCOVERY{Style.NORMAL}                                      │")
        print(f"{self.colors['info']}│  {c1}/add <n> <a> <k>{c2}  - Add friend (name, addr, key file)     │")
        print(f"{self.colors['info']}│  {c1}/remove <name>{c2}    - Remove a friend from your list       │")
        print(f"{self.colors['info']}│  {c1}/list{c2}             - Show all friends and groups          │")
        print(f"{self.colors['info']}│  {c1}/scan{c2}             - Discover peers on your local WiFi    │")
        print(f"{self.colors['info']}│                                                          │")
        print(f"{self.colors['info']}│ {Style.BRIGHT}CHATTING{Style.NORMAL}                                                 │")
        print(f"{self.colors['info']}│  {c1}/chat <name>{c2}      - Start a private chat session         │")
        print(f"{self.colors['info']}│  {c1}/gc_chat <name>{c2}   - Start a group chat session           │")
        print(f"{self.colors['info']}│  {c1}/sendimg <p> [m]{c2}  - Send an image (path, msg)            │")
        print(f"{self.colors['info']}│  {c1}/nearby <onion>{c2}   - Connect to a public relay lobby      │")
        print(f"{self.colors['info']}│  {c1}/goback{c2}           - Exit session and return to menu      │")
        print(f"{self.colors['info']}│                                                          │")
        print(f"{self.colors['info']}│ {Style.BRIGHT}GROUPS{Style.NORMAL}                                                   │")
        print(f"{self.colors['info']}│  {c1}/gc_create{c2}        - Create a group (name member1 ...)    │")
        print(f"{self.colors['info']}│  {c1}/gc_delete <g>{c2}    - Delete a group chat                  │")
        print(f"{self.colors['info']}│  {c1}/gc_kick <g> <f>{c2}  - Kick a member from a group           │")
        print(f"{self.colors['info']}└──────────────────────────────────────────────────────────┘")
        print(f"\n{Fore.YELLOW}{Style.BRIGHT}Tip:{Style.NORMAL} Enter a chat with {c1}/chat <name>{reset}, then just type and press Enter.\n")

    def set_network(self, network):
        mode = network.lower()
        if mode in ["tor", "i2p", "both"]:
            self.config["network"] = mode
            self.save_config()
            print(f"{self.colors['success']}[+] Network set to: {mode.upper()}")
            if mode in ("tor", "both") and not self.tor_ready:
                self.start_tor(exit_on_fail=False)
            if mode in ("i2p", "both") and not self.i2p_ready:
                self.start_i2p()
        else:
            print(f"{self.colors['error']}[!] Invalid network mode. Choose: tor, i2p, or both.")

    def add_friend(self, name, addr, key_path, addr2=None):
        fp = self.import_key(key_path)
        if fp:
            existing = self.friends.get(name, {})
            existing_onion = existing.get('onion')
            if self._is_i2p_addr(existing_onion):
                existing_onion = None
            entry = {
                'onion': existing_onion,
                'i2p': existing.get('i2p'),
                'fingerprint': fp
            }
            for a in (addr, addr2):
                if not a:
                    continue
                if self._is_i2p_addr(a):
                    entry['i2p'] = a
                else:
                    entry['onion'] = a
            self.friends[name] = entry
            self.save_friends()
            print(f"{self.colors['success']}[+] Friend '{name}' added!")

    def remove_friend(self, name):
        if name in self.friends:
            del self.friends[name]
            self.save_friends()
            print(f"{self.colors['success']}[+] Friend '{name}' removed.")

    def show_info(self):
        print(f"\n{self.colors['info']}=== MY INFO ===")
        print(f"{self.colors['success']}Network Mode:  {Fore.WHITE}{self.config.get('network', 'tor').upper()}")
        print(f"{self.colors['success']}Onion Address: {Fore.WHITE}{self.onion_address or 'Not started'}")
        print(f"{self.colors['success']}I2P Address:   {Fore.WHITE}{self.i2p_address or 'Not started'}")
        print(f"{self.colors['success']}Fingerprint:   {Fore.WHITE}{self.my_fingerprint}")
        public_key = self.gpg.export_keys(self.my_fingerprint)
        with open("my_key.asc", 'w') as f:
            f.write(public_key)
        print(f"{self.colors['success']}Public Key exported to: {Fore.WHITE}my_key.asc")
        print(f"{self.colors['info']}===============\n")

    def stop(self):
        self.i2p_ready = False
        if self.i2p_sam_sock:
            try:
                self.i2p_sam_sock.close()
            except Exception:
                pass
            self.i2p_sam_sock = None
        if self.i2p_process:
            try:
                self.i2p_process.terminate()
                self.i2p_process.wait(timeout=5)
            except Exception:
                try:
                    self.i2p_process.kill()
                except Exception:
                    pass
            self.i2p_process = None
        if hasattr(self, '_i2p_log_file') and self._i2p_log_file:
            try:
                self._i2p_log_file.close()
            except Exception:
                pass
            self._i2p_log_file = None
        if self.tor_process:
            self.tor_process.kill()

    def run(self):
        print("""
  ░██████  ░██                                 ░██      ░██████  ░██                      ░██    
 ░██   ░██ ░██                                 ░██     ░██   ░██ ░██                      ░██    
░██        ░████████   ░███████   ░███████  ░████████ ░██        ░████████   ░██████   ░████████ 
░██  █████ ░██    ░██ ░██    ░██ ░██           ░██    ░██        ░██    ░██       ░██     ░██    
░██     ██ ░██    ░██ ░██    ░██  ░███████     ░██    ░██        ░██    ░██  ░███████     ░██    
 ░██  ░███ ░██    ░██ ░██    ░██        ░██    ░██     ░██   ░██ ░██    ░██ ░██   ░██     ░██    
  ░█████░█ ░██    ░██  ░███████   ░███████      ░████   ░██████  ░██    ░██  ░█████░██     ░████      


⠀⠀⠀⠀⠀⢀⣴⣿⣿⣿⣦⠀
⠀⠀⠀⠀⣰⣿⡟⢻⣿⡟⢻⣧
⠀⠀⠀⣰⣿⣿⣇⣸⣿⣇⣸⣿
⠀⠀⣴⣿⣿⣿⣿⠟⢻⣿⣿⣿ -Fed's wont find us here 
⣠⣾⣿⣿⣿⣿⣿⣤⣼⣿⣿⠇
⢿⡿⢿⣿⣿⣿⣿⣿⣿⣿⡿⠀
⠀⠀⠈⠿⠿⠋⠙⢿⣿⡿⠁⠀                                                                                     
        """)
        print(f"{self.colors['info']}V1.3 By D3D5kull")
        print(f"{self.colors['info']}Tiktok: d3d5kull")
        
        net_mode = self.config.get('network', 'tor')
        if net_mode in ('tor', 'both'):
            self.start_tor(exit_on_fail=(net_mode == 'tor'))
        if net_mode in ('i2p', 'both'):
            self.start_i2p()
        self.start_discovery()
        self.start_listener()
        
        self.show_help()
        
        while True:
            try:
                prompt_prefix = ""
                if self.current_group:
                    prompt_prefix = f"{Fore.YELLOW}[Group: {self.current_group}] "
                elif self.current_chat:
                    prompt_prefix = f"{Fore.GREEN}[Chat: {self.current_chat}] "
                
                cmd_raw = input(f"{prompt_prefix}{self.colors['prompt']}ghostchat> {Style.RESET_ALL}").strip()
                if not cmd_raw:
                    continue
                
                if not cmd_raw.startswith("/"):
                    if self.current_group:
                        self.send_message(None, cmd_raw, group_id=self.current_group)
                    elif self.current_chat:
                        self.send_message(self.current_chat, cmd_raw)
                    else:
                        print(f"{self.colors['error']}Not in a chat session. Use /chat <name> or /gc_chat <name> first.")
                    continue

                parts = cmd_raw.split(" ")
                cmd = parts[0]
                
                if cmd == "/quit":
                    break
                elif cmd == "/help":
                    self.show_help()
                elif cmd == "/clear":
                    os.system('cls' if os.name == 'nt' else 'clear')
                    self.show_help()
                elif cmd in ["/goback", "/exit"]:
                    self.current_chat = self.current_group = None
                    print(f"{self.colors['info']}Exited chat session.")
                elif cmd == "/myinfo":
                    self.show_info()
                elif cmd == "/setname":
                    if len(parts) > 1:
                        self.config['username'] = parts[1]
                        self.save_config()
                        print(f"{self.colors['success']}[+] Username set to: {parts[1]}")
                elif cmd == "/list":
                    f_list = ", ".join(self.friends.keys()) if self.friends else "None"
                    g_list = ", ".join(self.groups.keys()) if self.groups else "None"
                    print(f"{self.colors['info']}Friends: {f_list}")
                    print(f"{self.colors['info']}Groups: {g_list}")
                elif cmd == "/add" and len(parts) > 3:
                    extra_addr = parts[4] if len(parts) > 4 else None
                    self.add_friend(parts[1], parts[2], parts[3], extra_addr)
                elif cmd == "/remove" and len(parts) > 1:
                    self.remove_friend(parts[1])
                elif cmd == "/chat" and len(parts) > 1:
                    if parts[1] in self.friends:
                        self.current_chat = parts[1]
                        self.current_group = None
                        if len(parts) > 2:
                            self.send_message(parts[1], " ".join(parts[2:]))
                    else:
                        print(f"{self.colors['error']}[!] Friend '{parts[1]}' not found.")
                elif cmd == "/gc_chat" and len(parts) > 1:
                    if parts[1] in self.groups:
                        self.current_group = parts[1]
                        self.current_chat = None
                        if len(parts) > 2:
                            self.send_message(None, " ".join(parts[2:]), group_id=parts[1])
                    else:
                        print(f"{self.colors['error']}[!] Group '{parts[1]}' not found.")
                elif cmd == "/sendimg":
                    target = self.current_chat
                    img_idx = 1
                    if not target and len(parts) > 2:
                        target = parts[1]
                        img_idx = 2
                    
                    if target and len(parts) >= img_idx + 1:
                        msg = " ".join(parts[img_idx+1:]) if len(parts) > img_idx + 1 else "Image"
                        self.send_message(target, msg, image_path=parts[img_idx])
                    else:
                        print(f"{self.colors['error']}Usage: /sendimg [name] <path> [message]")
                elif cmd == "/status":
                    print(f"{self.colors['info']}[*] Active Network Mode: {self.config.get('network', 'tor').upper()}")
                    if self.controller:
                        try:
                            bootstrap_phase = self.controller.get_info("status/bootstrap-phase")
                            print(f"{self.colors['info']}[*] Tor Status: {bootstrap_phase}")
                            circuits = self.controller.get_circuits()
                            print(f"{self.colors['info']}[*] Active Circuits: {len(circuits)}")
                            if not circuits:
                                print(f"{self.colors['warn']}[!] No active circuits. Tor might be struggling to connect.")
                        except Exception as e:
                            print(f"{self.colors['error']}[!] Could not get Tor status: {e}")
                    else:
                        print(f"{self.colors['warn']}[*] Tor controller not active.")
                    if self.i2p_ready:
                        print(f"{self.colors['success']}[*] I2P Status: Connected via SAM ({self.i2p_address})")
                    elif self.i2p_socks_available or self._is_port_open(I2P_SOCKS_PORT):
                        print(f"{self.colors['warn']}[*] I2P Status: Outbound SOCKS5 only (port {I2P_SOCKS_PORT}; SAM {I2P_SAM_PORT} disabled)")
                    else:
                        print(f"{self.colors['warn']}[*] I2P Status: Not connected")
                elif cmd == "/bridge":
                    if len(parts) > 1:
                        self.config['bridge'] = " ".join(parts[1:])
                        self.save_config()
                        print(f"{self.colors['success']}[+] Bridge set! Restart GhostChat to apply.")
                    else:
                        self.config['bridge'] = None
                        self.save_config()
                        print(f"{self.colors['success']}[+] Bridge cleared! Restart GhostChat to apply.")
                elif cmd == "/network":
                    if len(parts) > 1:
                        self.set_network(parts[1])
                    else:
                        print(f"{self.colors['info']}[*] Current network mode: {self.config.get('network', 'tor').upper()} (options: tor, i2p, both)")
                elif cmd == "/gc_create" and len(parts) > 2:
                    self.groups[parts[1]] = {'members': parts[2:]}
                    self.save_groups()
                    print(f"{self.colors['success']}[+] Group '{parts[1]}' created.")
                elif cmd == "/gc_delete" and len(parts) > 1:
                    if parts[1] in self.groups:
                        del self.groups[parts[1]]
                        self.save_groups()
                        print(f"{self.colors['success']}[+] Group '{parts[1]}' deleted.")
                elif cmd == "/gc_kick" and len(parts) > 2:
                    if parts[1] in self.groups and parts[2] in self.groups[parts[1]]['members']:
                        self.groups[parts[1]]['members'].remove(parts[2])
                        self.save_groups()
                        print(f"{self.colors['success']}[+] Kicked {parts[2]} from {parts[1]}")
                elif cmd == "/scan":
                    self.scan_area()
                elif cmd == "/nearby" and len(parts) > 1:
                    self.send_message(parts[1], f"{self.config['username']} joined.")
                elif cmd == "/colors":
                    print(f"\n{self.colors['warn']}Customizable Colors:")
                    print("1. Prompt")
                    print("2. Message Sender")
                    print("3. Message Text")
                    print("4. Info")
                    print("5. Reset to defaults")
                    choice = input(f"{self.colors['prompt']}Choose element (1-5): {Style.RESET_ALL}")
                    if choice == "5":
                        self.config["colors"] = {}
                        self.save_config(); self._set_colors()
                        continue
                    print(f"\n{Fore.RED}RED {Fore.GREEN}GREEN {Fore.YELLOW}YELLOW {Fore.BLUE}BLUE {Fore.MAGENTA}MAGENTA {Fore.CYAN}CYAN {Fore.WHITE}WHITE")
                    color_name = input("Enter color name: ").upper()
                    if hasattr(Fore, color_name):
                        mapping = {"1": "prompt", "2": "msg_sender", "3": "msg_text", "4": "info"}
                        if choice in mapping:
                            self.config.setdefault("colors", {})[mapping[choice]] = getattr(Fore, color_name)
                            self.save_config(); self._set_colors()
                else:
                    print(f"{self.colors['error']}Unknown command.")
            except KeyboardInterrupt:
                break
            except Exception as e:
                print(f"{self.colors['error']}Error: {e}")

        self.stop()

if __name__ == "__main__":
    app = GhostChat()
    try:
        app.run()
    except KeyboardInterrupt:
        app.stop()
