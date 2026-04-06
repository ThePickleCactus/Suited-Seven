
#Imports
import flet as ft
import socket
import requests
import threading
import struct
import platform
import time
import zlib
import base64
import marshal
import types
import io
import sys
import ast
import os
import re
import hashlib
import json
from datetime import datetime
from datetime import datetime, timezone









class MalwareRegistrar:
    def __init__(self, db_path="malware_registry.json"):
        self.db_path = db_path
        self.malware_db = self.load_db()

    def load_db(self):
        if os.path.exists(self.db_path):
            with open(self.db_path, "r") as f:
                return json.load(f)
        return {}

    def save_db(self):
        with open(self.db_path, "w") as f:
            json.dump(self.malware_db, f, indent=4)

    def hash_file(self, file_path):
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()

    def register_malware(self, file_path, description):
        file_hash = self.hash_file(file_path)
        if file_hash in self.malware_db:
            return f"Already registered: {file_hash}"

        self.malware_db[file_hash] = {
            "file_name": os.path.basename(file_path),
            "description": description,
            "date_registered": datetime.now(timezone.utc).isoformat(),
        }
        self.save_db()
        return f"Registered: {file_hash}"

    def get_malware_info(self, file_hash):
        return self.malware_db.get(file_hash, "Not found.")

    def list_all_malware(self):
        return self.malware_db

registrar = MalwareRegistrar()




def main(page: ft.Page):
    page.title = "Suited Seven"
    page.theme_mode = ft.ThemeMode.DARK
    page.window_width = 800
    page.window_height = 600

    # ONE shared FilePicker in overlay
    file_picker = ft.FilePicker()
    page.overlay.append(file_picker)

    # ---------- NsLookup ----------
    input_fieldns = ft.TextField(label="Enter Domain or IP")
    result_text = ft.Column()

    def get_ip(e):
        result_text.controls.clear()
        try:
            ip = socket.gethostbyname(input_fieldns.value)
            geo = requests.get(f"http://ip-api.com/json/{ip}").json()
            if geo["status"] == "success":
                city = geo.get("city", "Unknown")
                country = geo.get("country", "Unknown")
                isp = geo.get("isp", "Unknown")
                lat = geo.get("lat")
                lon = geo.get("lon")
                map_link = f"https://www.google.com/maps?q={lat},{lon}"
                result_text.controls.append(ft.Text(f"IP: {ip}"))
                result_text.controls.append(ft.Text(f"Approx. Location: {city}, {country}"))
                result_text.controls.append(ft.Text(f"ISP/Org: {isp}"))
                result_text.controls.append(ft.TextButton("Open Map", url=map_link))
                result_text.controls.append(ft.Text("⚠️ Note: Location is approximate and may reflect the server/ISP location, not the physical address of the company."))
            else:
                result_text.controls.append(ft.Text(f"IP: {ip}"))
                result_text.controls.append(ft.Text("Location not found"))
        except Exception as err:
            result_text.controls.append(ft.Text(f"Error resolving domain: {err}"))
        page.update()

    def get_domain(e):
        result_text.controls.clear()
        try:
            domain = socket.gethostbyaddr(input_fieldns.value)[0]
            result_text.controls.append(ft.Text(f"Domain: {domain}"))
        except Exception as err:
            result_text.controls.append(ft.Text(f"Error resolving IP: {err}"))
        page.update()

    # ---------- DreadMap ----------
    input_fieldMap1 = ft.TextField(label="Enter the Target Host")
    input_fieldMap2 = ft.TextField(label="Enter Starting Port")
    input_fieldMap3 = ft.TextField(label="Enter Ending Port")
    results_text = ft.Text()

    def Target(e):
        try:
            target = input_fieldMap1.value
            start_port = int(input_fieldMap2.value)
            end_port = int(input_fieldMap3.value)
            target_ip = socket.gethostbyname(target)
            output = f"\nScanning target: {target} ({target_ip})\n"
            output += f"Scan started at: {datetime.now()}\n\n"
            for port in range(start_port, end_port + 1):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    result = sock.connect_ex((target_ip, port))
                    if result == 0:
                        try:
                            service = socket.getservbyport(port)
                        except:
                            service = "unknown"
                        output += f"Port {port}/tcp OPEN | Service: {service}\n"
                    sock.close()
                except socket.error:
                    pass
        except:
            output = "Hostname could not be resolved.\n"
        output += f"\nScan completed at: {datetime.now()}\n"
        results_text.value = output
        page.update()

    # ---------- Dread Shark / Packet Reader ----------
    capture_output = ft.Column(scroll="auto", height=400)
    capture = {"active": False}

    def parse_ip_header(packet):
        iph = struct.unpack("!BBHHHBBH4s4s", packet[20:40])
        protocol = iph[6]
        src = socket.inet_ntoa(iph[8])
        dst = socket.inet_ntoa(iph[9])
        ip_len = (iph[0] & 0xF) * 4
        return protocol, src, dst, ip_len

    def parse_tcp(packet, ip_len):
        tcph = struct.unpack("!HHLLBBHHH", packet[20+ip_len:40+ip_len])
        return f"TCP {tcph[0]} → {tcph[1]} | Seq={tcph[2]} Ack={tcph[3]}"

    def parse_udp(packet, ip_len):
        udph = struct.unpack("!HHHH", packet[20+ip_len:28+ip_len])
        return f"UDP {udph[0]} → {udph[1]} | Len={udph[2]}"

    def parse_icmp(packet, ip_len):
        icmph = struct.unpack("!BBH", packet[20+ip_len:24+ip_len])
        return f"ICMP Type={icmph[0]} Code={icmph[1]}"

    def start_capture(e, protocols=["TCP", "UDP", "ICMP", "OTHER"], max_packets=50):
        capture_output.controls.clear()
        capture["active"] = True
        page.update()

        def run_capture():
            try:
                system_name = platform.system().lower()
                if system_name == "windows":
                    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                else:
                    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))

                count = 0
                while capture["active"] and count < max_packets:
                    raw_packet = sock.recvfrom(65535)[0]
                    proto, src, dst, ip_len = parse_ip_header(raw_packet)
                    if proto == 6 and "TCP" in protocols:
                        detail = parse_tcp(raw_packet, ip_len)
                        proto_name = "TCP"
                    elif proto == 17 and "UDP" in protocols:
                        detail = parse_udp(raw_packet, ip_len)
                        proto_name = "UDP"
                    elif proto == 1 and "ICMP" in protocols:
                        detail = parse_icmp(raw_packet, ip_len)
                        proto_name = "ICMP"
                    elif "OTHER" in protocols:
                        detail = "Other Protocol"
                        proto_name = "OTHER"
                    else:
                        continue
                    capture_output.controls.append(ft.Text(f"{src} → {dst} | {proto_name} | {detail}"))
                    page.update()
                    count += 1
                sock.close()
                capture_output.controls.append(ft.Text("Capture Stopped."))
                page.update()
            except Exception as err:
                capture_output.controls.append(ft.Text(f"Error: {err}"))
                page.update()

        threading.Thread(target=run_capture, daemon=True).start()

    def stop_capture(e):
        capture["active"] = False
        capture_output.controls.append(ft.Text("Capture stopped."))
        page.update()

    def packet_reader(e):
        capture_output.controls.clear()
        capture["active"] = True
        page.update()

        def run_packet():
            try:
                sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
                packet_count = 0
                max_packets = 50
                while capture["active"] and packet_count < max_packets:
                    raw_data, addr = sock.recvfrom(65535)
                    dest_mac, src_mac, proto = struct.unpack('!6s6sH', raw_data[14:14+14])
                    output = f"ETH {src_mac} → {dest_mac} | Proto: {hex(proto)}\n"
                    if proto == 0x0800:
                        iph = struct.unpack('!BBHHHBBH4s4s', raw_data[14:34])
                        ihl = (iph[0] & 0xF) * 4
                        proto_ip = iph[6]
                        src_ip = socket.inet_ntoa(iph[8])
                        dst_ip = socket.inet_ntoa(iph[9])
                        output += f"IP {src_ip} → {dst_ip} | Proto: {proto_ip}\n"
                    capture_output.controls.append(ft.Text(output))
                    packet_count += 1
                    page.update()
                sock.close()
                capture_output.controls.append(ft.Text("Advanced reader stopped"))
                page.update()
            except Exception as err:
                capture_output.controls.append(ft.Text(f"Error: {err}"))
                page.update()

        threading.Thread(target=run_packet, daemon=True).start()

    def stop_packet_reader(e):
        capture["active"] = False
        capture_output.controls.append(ft.Text("Stopping capture..."))
        page.update()

    # ---------- Payload Packer ----------
    def pack_payload_code(payload_input, payload_output):
        try:
            payload_code = payload_input.value
            compiled_code = compile(payload_code, '<payload>', 'exec')
            marshaled_code = marshal.dumps(compiled_code)
            compressed_code = zlib.compress(marshaled_code)
            encoded_code = base64.b64encode(compressed_code).decode('utf-8')
            payload_output.value = encoded_code
        except Exception as err:
            payload_output.value = f'Error: {err}'
        page.update()

    def unpack_and_execute_code(e, payload_output, result_output):
        try:
            encoded_payload = payload_output.value
            compressed_code = base64.b64decode(encoded_payload)
            marshaled_code = zlib.decompress(compressed_code)
            code_obj = marshal.loads(marshaled_code)
            buffer = io.StringIO()
            sys_stdout = sys.stdout
            sys.stdout = buffer
            exec(code_obj, {})
            sys.stdout = sys_stdout
            result = buffer.getvalue()
            result_output.controls.clear()
            result_output.controls.append(ft.Text(result))
        except Exception as err:
            result_output.controls.clear()
            result_output.controls.append(ft.Text(f'Error: {err}'))
        page.update()

    def handle_execute(e, payload_output, result_output, status_text):
        try:
            encoded_payload = payload_output.value
            if not encoded_payload.strip():
                status_text.value = "⚠️ No encoded payload to execute"
                page.update()
                return
            unpack_and_execute_code(e, payload_output, result_output)
            status_text.value = "✅ Payload executed (check terminal output)"
        except Exception as err:
            status_text.value = f"❌ Execution error: {err}"
        page.update()

    # ---------- Page layouts ----------
    content = ft.Column()

    def show_home():
        content.controls.clear()
        content.controls.extend([
            ft.Text("Suited Seven", size=60, weight=ft.FontWeight.BOLD),
            ft.Text("Welcome to your Penetration Testing Toolkit!", size=30),
            ft.Text("The project, known as Suited Seven, aims to provide an innovative and versatile toolset that empowers \ncybersecurity professionals to simulate, detect, and defend against real-world threats."),
        ])
        page.update()

    def show_network():
        content.controls.clear()
        content.controls.extend([
            ft.Text("Network Tool", size=25),
            input_fieldns,
            ft.Row([
                ft.ElevatedButton("Get IP", on_click=get_ip),
                ft.ElevatedButton("Get Domain", on_click=get_domain),
            ]),
            result_text,
        ])
        page.update()

    def show_dreadmap():
        content.controls.clear()
        content.controls.extend([
            ft.Text("Dread Map", size=25),
            ft.Row([input_fieldMap1]),
            ft.Row([input_fieldMap2]),
            ft.Row([input_fieldMap3]),
            ft.ElevatedButton("Begin Scanning", on_click=Target),
            ft.Text("Results:", size=15),
            results_text,
        ])
        page.update()

    def show_dreadshark():
        content.controls.clear()
        content.controls.extend([
            ft.Text("Dread Shark", size=25),
            ft.Row([
                ft.ElevatedButton("Start Capture", on_click=start_capture),
                ft.ElevatedButton("Stop Capture", on_click=stop_capture),
            ]),
            capture_output,
        ])
        page.update()

    def show_DreadPacket():
        content.controls.clear()
        content.controls.extend([
            ft.Text("Advanced Packet Reader", size=25),
            ft.Row([
                ft.ElevatedButton("Start Capture", on_click=packet_reader),
                ft.ElevatedButton("Stop Capture", on_click=stop_packet_reader),
                ft.ElevatedButton("Clear Output", on_click=lambda e: (capture_output.controls.clear(), page.update())),
            ]),
            ft.Text("Captured Packets:"),
            capture_output,
        ])
        page.update()

    def show_payload_tool():
        content.controls.clear()
        payload_input = ft.TextField(label="Enter Python Payload", multiline=True, min_lines=8, max_lines=12)
        payload_output = ft.TextField(label="Encoded Payload", multiline=True, read_only=True, min_lines=6)
        result_output = ft.Column(scroll="auto", height=200)
        status_text = ft.Text("")
        buttons = ft.Row([
            ft.ElevatedButton("Pack Payload", on_click=lambda e: pack_payload_code(payload_input, payload_output)),
            ft.ElevatedButton("Execute Payload", on_click=lambda e: handle_execute(e, payload_output, result_output, status_text)),
        ])
        content.controls.extend([
            ft.Text("Payload Packer Tool", size=25, weight=ft.FontWeight.BOLD),
            payload_input,
            buttons,
            payload_output,
            ft.Text("Execution Output:"),
            result_output,
            status_text,
        ])
        page.update()

    def show_malware_registry():
        content.controls.clear()
        desc_input = ft.TextField(label="Malware Description", width=400)
        hash_input = ft.TextField(label="Search by SHA256 Hash", width=400)
        output_box = ft.Column(scroll="auto", height=250, spacing=5)

        def handle_register_local(e):
            output_box.controls.clear()
            if not file_picker.result or not file_picker.result.files:
                output_box.controls.append(ft.Text("No file selected."))
            else:
                file_path = file_picker.result.files[0].path
                result = registrar.register_malware(file_path, desc_input.value)
                output_box.controls.append(ft.Text(result))
            page.update()

        def handle_lookup_local(e):
            output_box.controls.clear()
            info = registrar.get_malware_info(hash_input.value)
            output_box.controls.append(ft.Text(str(info)))
            page.update()

        def handle_list_all_local(e):
            output_box.controls.clear()
            for h, info in registrar.list_all_malware().items():
                output_box.controls.append(
                    ft.Text(f"{info['file_name']} | {h} | {info['description']}")
                )
            page.update()

        content.controls.extend([
            ft.Text("Malware Registry Tool", size=25, weight=ft.FontWeight.BOLD),
            ft.Row([
                ft.ElevatedButton(
                    "Select File",
                    on_click=lambda e: file_picker.pick_files(allow_multiple=False)
                ),
                ft.Text("Selected file will appear after choosing.", size=12, italic=True),
            ]),
            desc_input,
            ft.ElevatedButton("Register Malware", on_click=handle_register_local),
            ft.Divider(),
            hash_input,
            ft.Row([
                ft.ElevatedButton("Lookup Malware", on_click=handle_lookup_local),
                ft.ElevatedButton("List All Malware", on_click=handle_list_all_local),
            ]),
            ft.Text("Results:", size=18, weight=ft.FontWeight.BOLD),
            output_box,
        ])
        page.update()

    # ---------- Navigation ----------
    def handle_nav_change(e):
        if e.control.selected_index == 0:
            show_home()
        elif e.control.selected_index == 1:
            show_network()
        elif e.control.selected_index == 2:
            show_dreadmap()
        elif e.control.selected_index == 3:
            show_dreadshark()
        elif e.control.selected_index == 4:
            show_DreadPacket()
        elif e.control.selected_index == 5:
            show_payload_tool()
        elif e.control.selected_index == 6:
            show_malware_registry()

    sidebar = ft.NavigationRail(
        selected_index=0,
        label_type=ft.NavigationRailLabelType.ALL,
        destinations=[
            ft.NavigationRailDestination(icon=ft.Icons.HOME, label="Home"),
            ft.NavigationRailDestination(icon=ft.Icons.COMPUTER, label="Network"),
            ft.NavigationRailDestination(icon=ft.Icons.MAP, label="DreadMap"),
            ft.NavigationRailDestination(icon=ft.Icons.FINGERPRINT, label="Dread Shark"),
            ft.NavigationRailDestination(icon=ft.Icons.BOOK, label="Dread Packet"),
            ft.NavigationRailDestination(icon=ft.Icons.SECURITY, label="Packet Payload"),
            ft.NavigationRailDestination(icon=ft.Icons.APP_REGISTRATION_OUTLINED, label="Attack Register"),
        ],
        on_change=handle_nav_change,
    )

    page.add(
        ft.Row(
            [
                sidebar,
                ft.VerticalDivider(width=1),
                content,
            ],
            expand=True,
        )
    )

    show_home()


ft.app(target=main)