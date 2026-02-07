"""ECU process simulation using python-can for precise timing."""
import sys
import os

# Add parent directory to path for common imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import time
import random
import logging
import threading
from multiprocessing import Process
from typing import Dict, List

try:
    import can
except ImportError:
    print("ERROR: python-can not installed. Run: pip install python-can")
    sys.exit(1)

from common.can_id_sheet import CANFrame, VehicleSegment, Frequency

logger = logging.getLogger(__name__)


class ECUProcess(Process):
    """Simulates a single vehicle domain ECU sending periodic CAN frames.

    Uses python-can for direct SocketCAN access with sub-millisecond timing.
    """

    def __init__(self, segment: VehicleSegment, interface: str = "vcan0",
                 duration_s: float = 60.0, jitter_sigma_ms: float = 1.0):
        super().__init__(daemon=True)
        self.segment = segment
        self.interface = interface
        self.duration_s = duration_s
        self.jitter_sigma_ms = jitter_sigma_ms
        self.name = f"ECU-{segment.name}"

        # Collect frames this ECU is responsible for sending
        self.frames_by_freq: Dict[Frequency, List[CANFrame]] = {}
        for frame in CANFrame:
            if frame.source == segment:
                freq = frame.interval
                if freq not in self.frames_by_freq:
                    self.frames_by_freq[freq] = []
                self.frames_by_freq[freq].append(frame)

    def _generate_payload(self, frame: CANFrame) -> bytes:
        """Generate realistic-looking payload data.

        In a real system this would encode signal values via DBC.
        For simulation, we use slowly-changing counter + noise.
        """
        base = int(time.time() * 10) & 0xFF
        return bytes([
            (frame.value >> 8) & 0xFF,  # Echo of ID high byte
            frame.value & 0xFF,          # Echo of ID low byte
            base,                         # Counter
            (base + 1) & 0xFF,
            random.randint(0, 255),       # Simulated sensor noise
            random.randint(0, 255),
            0x00,
            0x00
        ])

    def _send_periodic_group(self, bus: can.Bus, frames: List[CANFrame],
                              interval_s: float, stop_event: threading.Event):
        """Send a group of frames at the specified interval."""
        next_send = time.perf_counter()
        end_time = time.time() + self.duration_s

        while not stop_event.is_set() and time.time() < end_time:
            for frame in frames:
                if stop_event.is_set():
                    break
                msg = can.Message(
                    arbitration_id=frame.value,
                    data=self._generate_payload(frame),
                    is_extended_id=False
                )
                try:
                    bus.send(msg)
                except can.CanError as e:
                    logger.warning(f"{self.name}: Send error: {e}")

            next_send += interval_s
            # Add Gaussian jitter for realism
            jitter = random.gauss(0, self.jitter_sigma_ms / 1000.0)
            sleep_time = (next_send - time.perf_counter()) + jitter
            if sleep_time > 0:
                time.sleep(sleep_time)

    def run(self):
        """Main ECU process loop."""
        logger.info(f"{self.name} starting on {self.interface}")

        try:
            bus = can.Bus(self.interface, interface='socketcan')
        except Exception as e:
            logger.error(f"{self.name}: Failed to open CAN bus: {e}")
            return

        stop_event = threading.Event()

        # Start a thread for each frequency group
        threads = []
        for freq_enum, frames in self.frames_by_freq.items():
            interval = freq_enum.value
            t = threading.Thread(
                target=self._send_periodic_group,
                args=(bus, frames, interval, stop_event),
                daemon=True,
                name=f"{self.name}-{freq_enum.name}"
            )
            threads.append(t)
            logger.info(f"  {self.name}: {len(frames)} frames at {interval}s "
                       f"interval ({freq_enum.name})")

        for t in threads:
            t.start()

        # Wait for duration or until all threads complete
        try:
            time.sleep(self.duration_s)
        except KeyboardInterrupt:
            pass
        finally:
            stop_event.set()
            for t in threads:
                t.join(timeout=2.0)
            bus.shutdown()
            logger.info(f"{self.name} finished")
