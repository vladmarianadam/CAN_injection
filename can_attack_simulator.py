
import time
import threading
import os

NORMAL_IDS = ["100", "200", "300", "400"]
NORMAL_DATA = ["11", "22", "33", "44", "55", "66", "77", "88"]
ATTACK_ID = "2A4"
ATTACK_DATA = "DEADBEEF"
VCAN_INTERFACE = "vcan0"

def send_normal_traffic():
    print("Starting normal CAN traffic...")
    while True:
        for can_id in NORMAL_IDS:
            data = ''.join(NORMAL_DATA)
            os.system(f"cansend {VCAN_INTERFACE} {can_id}#{data}")
            time.sleep(0.02)  # 50 Hz
        time.sleep(0.02)

def send_attack_traffic(duration=5):
    print("Starting attack injection for {} seconds...".format(duration))
    end_time = time.time() + duration
    while time.time() < end_time:
        os.system(f"cansend {VCAN_INTERFACE} {ATTACK_ID}#{ATTACK_DATA}")
        time.sleep(0.02)  # 50 Hz
    print("Attack injection completed.")

if __name__ == "__main__":
    # Start normal traffic in background thread
    normal_thread = threading.Thread(target=send_normal_traffic, daemon=True)
    normal_thread.start()

    # Wait a few seconds before injecting attack
    time.sleep(5)

    # Inject attack for specific duration
    send_attack_traffic(duration=5)

    # Continue normal traffic for observation
    print("Continuing normal traffic for observation...")
    time.sleep(10)

    print("Simulation finished. You can stop with CTRL+C.")
