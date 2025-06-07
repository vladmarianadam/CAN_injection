import socket
import can

UDP_IP = "127.0.0.1"
UDP_PORT = 4789

# Create UDP socket
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

# Set up CAN interface
can_interface = "vcan0"
bus = can.interface.Bus(can_interface, bustype='socketcan')

print(f"Listening on {can_interface}, forwarding to {UDP_IP}:{UDP_PORT}...")

try:
    for msg in bus:
        # Encode CAN ID and data into bytes
        payload = msg.arbitration_id.to_bytes(2, 'little') + msg.data
        sock.sendto(payload, (UDP_IP, UDP_PORT))
        print(f"Forwarded: ID={hex(msg.arbitration_id)} Data={msg.data.hex()}")
except KeyboardInterrupt:
    print("Forwarder stopped.")
