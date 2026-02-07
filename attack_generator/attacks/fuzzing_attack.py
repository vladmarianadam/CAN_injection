"""Fuzzing Attack - Send random CAN IDs and payloads."""
import time
import random
from .base_attack import BaseAttack, AttackResult


class FuzzingAttack(BaseAttack):
    """Send frames with random CAN IDs and random payloads.

    Tests IDS ability to detect unknown/unexpected traffic.
    Can discover vulnerabilities in ECU input validation.
    """

    def __init__(self, interface: str = "vcan0",
                 rate_hz: float = 500.0,
                 id_range: tuple = (0x000, 0x7FF)):
        """Initialize fuzzing attack.

        Args:
            interface: CAN interface name
            rate_hz: Fuzzing rate in Hz (default: 500)
            id_range: Range of CAN IDs to fuzz (default: full 11-bit range)
        """
        super().__init__(interface)
        self.interval = 1.0 / rate_hz
        self.id_min, self.id_max = id_range

    def execute(self, duration_s: float = 5.0) -> AttackResult:
        """Execute fuzzing attack for specified duration.

        Args:
            duration_s: Attack duration in seconds

        Returns:
            AttackResult with attack statistics
        """
        count = 0
        injected_ids = set()
        start = time.time()
        end_time = start + duration_s

        while time.time() < end_time:
            random_id = random.randint(self.id_min, self.id_max)
            random_dlc = random.randint(1, 8)
            random_data = bytes(random.randint(0, 255)
                                for _ in range(random_dlc))

            if self._send(random_id, random_data):
                count += 1
                injected_ids.add(random_id)

            time.sleep(self.interval)

        return AttackResult(
            attack_type="fuzzing",
            start_time=start,
            end_time=time.time(),
            frames_injected=count,
            injected_ids=list(injected_ids)[:20],  # Sample of IDs used
            description=f"Fuzzed {count} frames, "
                       f"{len(injected_ids)} unique IDs in range "
                       f"0x{self.id_min:03X}-0x{self.id_max:03X}"
        )
