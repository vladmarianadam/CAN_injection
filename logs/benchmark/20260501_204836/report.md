# CAN IPS Benchmark Report

**Run:** `20260501_204836`  
**Collection duration per scenario:** 60s

| Metric                     | No Gateway | IDS (no ML) | IPS (no ML) | IPS + ML |
| -------------------------- | ---------- | ----------- | ----------- | -------- |
| Throughput vcan0 (fps)     | 1776.1     | 1775.9      | 1776.0      | 1747.9   |
| Throughput vcan1 (fps)     | 1687.2     | 1687.1      | 3462.9      | 3321.0   |
| Forward rate (%)           | 95.0       | 95.0        | 195.0       | 190.0    |
| Frames matched for latency | 97695      | 97643       | 103271      | 102499   |
| Latency mean (ms)          | 1.434      | 1.569       | 1.064       | 1.579    |
| Latency median (ms)        | 1.012      | 1.194       | 0.837       | 1.317    |
| Latency p95 (ms)           | 3.626      | 3.726       | 2.633       | 3.705    |
| Latency p99 (ms)           | 5.271      | 5.389       | 3.590       | 4.950    |
| Latency std (ms)           | 1.184      | 1.185       | 0.771       | 1.122    |
| Gateway frames received    | 0          | 124334      | 124326      | 122721   |
| Gateway frames blocked     | 0          | 0           | 0           | 6116     |
| CPU mean (%)               | N/A        | 21.4        | 26.7        | 40.1     |
| CPU max (%)                | N/A        | 22.3        | 29.1        | 45.4     |
| Memory mean (MB)           | N/A        | 37.9        | 37.9        | 42.9     |
| Memory max (MB)            | N/A        | 38.4        | 38.5        | 44.0     |
| ML anomaly alerts          | 0          | 0           | 0           | 6595     |
| ML false positive rate (%) | 0.000      | 0.000       | 0.000       | 5.374    |

## Notes
- **Latency** = forwarding delay vcan0→vcan1; frames matched by (arb_id, payload).
- **Forward rate** = vcan1 frames / vcan0 frames.
- **ML false positive rate** = ML_ANOMALY alerts / total frames received (normal traffic only).
- **N/A** = metric not applicable for this scenario.