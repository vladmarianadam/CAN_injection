# State of the Art — CAN Bus Intrusion Detection and Prevention

**Scope:** Literature review of intrusion detection and prevention systems (IDS/IPS) for the Controller Area Network (CAN) bus, with emphasis on machine-learning approaches (especially LSTM autoencoders), public datasets, and multi-stage detection pipelines. Compiled to anchor the methodology of this thesis in the published state of the art and to identify where the proposed testbed contributes.

---

## 1. CAN Bus Security: Threat Model

The Controller Area Network (ISO 11898) was standardised in the 1980s for in-vehicle communication and provides no native confidentiality, integrity, authentication, or sender authorisation. Any node electrically connected to the bus can read or transmit any frame at any priority, which is the root cause of the entire CAN attack surface explored in this thesis. Recent surveys document this consistently: every published CAN IDS work begins from the same set of design weaknesses — no encryption, no authentication, broadcast medium with priority arbitration — and proposes detection rather than prevention as the practical mitigation, since hardware retrofits across the OEM supply chain are infeasible ([Survey of Anomaly Detection in In-Vehicle Networks, Özdemir et al. 2024](https://arxiv.org/abs/2409.07505), [AI-Based IDS for In-Vehicle Networks Survey, ACM CSUR 2023](https://dl.acm.org/doi/10.1145/3570954)).

The canonical taxonomy of CAN attacks, refined in the ROAD dataset paper, comprises:

| Attack class | Mechanism | What it produces on the bus |
|---|---|---|
| **Fabrication / Injection** | Attacker transmits new frames with arbitrary IDs and payloads | Out-of-whitelist IDs, anomalous payload byte distributions, abnormal frequency for an injected ID |
| **DoS / Flooding** | High-priority ID (often `0x000`) transmitted at maximum rate | Bus saturation, legitimate traffic starved, high-rate priority traffic |
| **Fuzzing** | Random IDs and random payloads | High payload entropy, unknown IDs, broken framing semantics |
| **Replay** | Previously-captured legitimate frames re-transmitted | Identical payloads recurring with wrong inter-arrival timing |
| **Masquerade / Suspension+Spoof** | One ECU silenced, attacker transmits in its place | Identical IDs but altered payload trajectories; subtle IAT and Hamming-distance shifts |
| **Diagnostic (UDS) misuse** | Service requests on diagnostic IDs (e.g. `0x7DF`) outside service mode | Diagnostic frames during normal vehicle operation |

This thesis exercises all six classes through the attack generator described in [Methodology Validation](methodology_validation.md).

---

## 2. Three Families of CAN IDS

The published literature converges on three detector families, often combined in cascades. The taxonomy below follows the [ACM Computing Surveys review by Lampe and Meng (2023)](https://dl.acm.org/doi/10.1145/3570954) and the more recent [arXiv survey by Wu et al. (2025)](https://arxiv.org/abs/2505.11551).

### 2.1 Rule-based / signature-based

Whitelists, blacklists, payload signature matching, diagnostic-service blocking. Strong against attacks that violate hard structural invariants (unknown IDs, malformed UDS), useless against attacks that respect the protocol's surface form (replay, masquerade). Standard practice across embedded firewalls and the basis of stage 1 in essentially every multi-stage CAN IDS.

### 2.2 Statistical / frequency-based

Inter-arrival time (IAT), per-ID rate, payload entropy, Hamming distance between consecutive payloads, clock-skew fingerprinting. The earliest CAN IDS proposals were in this family ([Frequency-based anomaly detection for the automotive CAN bus](https://www.researchgate.net/publication/300413774_Frequency-based_anomaly_detection_for_the_automotive_CAN_bus); [Modeling Inter-Signal Arrival Times](https://www.researchgate.net/publication/317018072_Modeling_inter-signal_arrival_times_for_accurate_detection_of_CAN_bus_signal_injection_attacks_a_data-driven_approach_to_in-vehicle_intrusion_detection)). The 2023 [Sensors paper by Bao et al.](https://www.mdpi.com/1424-8220/23/7/3554) shows that purely statistical detectors can match or exceed early ML approaches on injection and DoS while running in microseconds per frame, but they remain weak against context-aware attacks where each individual frame is structurally plausible.

### 2.3 Machine-learning-based

The largest and fastest-moving family. Sub-categories:

- **Reconstruction-based (autoencoders).** Train an autoencoder on benign traffic; treat large reconstruction error as anomalous. The canonical reference is [CANnolo (Longari et al., IEEE TIV 2020)](https://ieeexplore.ieee.org/document/9262960), which introduced the LSTM-autoencoder formulation for CAN with a sliding-window-of-frames input and an MSE-based threshold. CANnolo is the direct intellectual ancestor of this thesis's ML stage; the choice of window size 20-40 frames, the unsupervised "normal-only" training assumption, and the per-window MSE threshold all originate there.
- **Sequence classifiers (LSTM / Bi-LSTM / Transformer).** Supervised models that classify each window or frame. Recent examples: [HybridSecNet (LSTM-CNN hybrid)](https://link.springer.com/article/10.1007/s42979-024-03465-1), [Securing CAN with deep learning (Nat. Sci. Rep. 2025)](https://www.nature.com/articles/s41598-025-98433-x). Tend to achieve higher reported accuracy than autoencoders but require labelled attack data — a real-world limitation since attacks are by definition rare and novel.
- **Generative classifiers.** Recent work explores diffusion and GAN-style approaches ([An Anomaly Detection System Based on Generative Classifiers, arXiv 2024](https://arxiv.org/abs/2412.20255)).
- **Graph-based and spatiotemporal.** [Graph ML for masquerade detection (arXiv 2024)](https://arxiv.org/abs/2408.05427); [Spatiotemporal deep learning (IEEE T-ITS 2023)](https://dl.acm.org/doi/10.1109/TITS.2023.3286611).
- **Multi-autoencoder per-feature.** [Multiple LSTM-Autoencoder paper (Electronics 2023)](https://www.mdpi.com/2079-9292/12/17/3543) runs separate autoencoders for transmission interval and payload features, which is methodologically the closest analogue to the multi-stage pipeline in this thesis (where stage 2 handles statistical features and stage 3 handles learnt features in a single autoencoder).

A consistent finding across the deep-learning literature is that autoencoders trained on "normal" data achieve the lowest false-negative rate but pay for it in false-positive rate — the [Afify et al. (2023) "Zero False Negative Rate" paper](https://www.researchgate.net/publication/374879682_Achieving_a_Zero_False_Negative_Rate_Unsupervised_Detection_on_Controller_Area_Network_CAN_Bus_with_LSTM-Based_Autoencoder) reports this trade-off explicitly. The 0.5% FPR observed in this thesis's testbed is in line with published autoencoder figures on similar synthetic-traffic benchmarks.

### 2.4 Multi-stage pipelines

Stacked detectors — rule, then statistical, then ML — are widely advocated but rarely benchmarked end-to-end in the open literature. The motivation is uniformly stated as: rule-based catches the easy attacks at microsecond cost, statistical adds frequency- and payload-anomaly coverage at sub-millisecond cost, ML covers the remaining context-aware attacks at higher cost. [Multi-stage IDS work from outside the CAN domain](https://www.nature.com/articles/s41598-025-96303-0) is more mature; CAN-specific multi-stage IDSs are an open opportunity that this thesis directly addresses.

---

## 3. Public Datasets and Benchmarks

The choice of dataset largely determines what claims a CAN IDS paper can make. Four corpora dominate:

| Dataset | Origin | Size | Attacks | Notes |
|---|---|---|---|---|
| **HCRL Car-Hacking** | Hyundai YF Sonata, OBD-II logged | 30-40 min per attack file | DoS, fuzzy, gear-spoof, RPM-spoof | Most-used benchmark; payloads synthetic, periodic injection — known to differ from real attacks ([HCRL page](https://ocslab.hksecurity.net/Datasets/car-hacking-dataset)) |
| **ROAD** | Oak Ridge National Laboratory dynamometer | 3.5+ hours benign + attacks | Fabrication (stealthy single-frame), suspension, simulated masquerade | First open dataset with physically verified stealthy attacks ([ORNL paper, PLOS ONE 2024](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0296879), [arXiv 2101.05781](https://arxiv.org/abs/2101.05781)) |
| **CAN-MIRGU** | Modern AV-capable vehicle, on-road | 17 h benign + 26 real attacks + 10 simulated | DoS, fuzzy, replay, spoofing, masquerade, suspension | Released at VehicleSec 2024; arguably the highest-fidelity public dataset ([NDSS paper](https://www.ndss-symposium.org/wp-content/uploads/vehiclesec2024-43-paper.pdf), [GitHub](https://github.com/sampathrajapaksha/CAN-MIRGU)) |
| **SynCAN (Bosch)** | Synthesised + signal-translated | Signal-space benchmark | DoS, suspension, masquerade | Signal-level rather than frame-level — useful for IDSs that consume decoded signals |
| **CrySyS** | CrySyS Lab | Logs with fabrication + masquerade | Fabrication, masquerade | [Nature Scientific Data 2023](https://www.nature.com/articles/s41597-023-02716-9) |
| **CICIoV2024** | Canadian Institute for Cybersecurity | Internet-of-Vehicles focus | Multi-class | [MDPI Future Internet 2025](https://www.mdpi.com/1999-5903/18/1/42) |

A 2023 dataset survey ([Mehedi et al., CMC](https://www.techscience.com/cmc/v76n3/54350/html)) compares these corpora on coverage and realism. The recurring critique is that synthetic-injection datasets like HCRL flag attacks too easily — almost any IDS achieves > 99% accuracy on them — leading to inflated published metrics that do not transfer to physically realistic attacks like those in ROAD and CAN-MIRGU.

This thesis sidesteps the dataset-choice problem by generating its own benign traffic from a deterministic ECU simulator and its own attack frames from a controllable attack generator. The cost is reduced realism versus on-road datasets; the benefit is a fully reproducible benchmark in which attack timing and target IDs are perfectly known ground truth — exactly the property needed for the per-attack precision/recall analysis in chapter Results.

---

## 4. Evaluation Metrics

The IDS literature evaluates detectors along four axes:

1. **Detection quality.** TP, FP, FN, TN; precision, recall, F1; ROC curves and AUC. Frame-level granularity is the most common, though some authors compute attack-window-level metrics (any TP within the window counts as a detection).
2. **False positive rate on benign traffic.** Critical for IPS (active blocking) — high FPR breaks legitimate vehicle function. Targets in the literature range from 1% (lenient) to 0.01% (strict for safety-critical IDs).
3. **Latency / overhead.** Per-frame processing time. Embedded constraints are strict: the [FPGA IDS paper by Khandelwal et al. (arXiv 2024)](https://arxiv.org/abs/2401.10724) reports 0.24 ms per frame as a target.
4. **Resource consumption.** Energy, memory, CPU. The same FPGA paper reports 2.1 mJ/inference for a quantised autoencoder.

This thesis reports all four. Detection quality and FPR live in the benchmark report; latency CDF and per-stage CPU/memory live in the same report's table.

---

## 5. Comparison Frame for This Thesis

The following table summarises the design choices in this thesis against the canonical CANnolo reference and against the broader ML-IDS family. Detailed justification is in [Methodology Validation](methodology_validation.md).

| Design choice | This thesis | CANnolo | Common practice |
|---|---|---|---|
| Detector pipeline | 3-stage: rules → stats → LSTM-AE | LSTM-AE only | Mostly single-stage |
| Training data | Live capture from ECU simulator, 30 min | Real vehicle CAN log, hours | Public datasets (HCRL, ROAD) |
| Window size (ML) | 20 frames | 20–40 frames | 20–50 frames |
| Feature input | 16 hand-crafted features (IAT stats, payload byte means, entropy, Hamming, frequency) | Raw payload sequence | Mix; raw bytes increasingly common |
| Normalisation | Per-feature mean/std with std floor + drop of dead features | Min-max per byte | Per-feature standardisation common |
| Threshold | 99th percentile of validation reconstruction errors, with FPR guardrail abort | Manual / per-ID tuning | 95th–99th percentile typical |
| Mode | Active IPS (block) or passive IDS (alert) | IDS | Both reported, IPS rarer |
| Active-features mask | Yes — features with std < 1e-3 dropped | No | Rare; this is an addition |
| Reproducibility artefact | Docker testbed + benchmark report | Code repository | Variable |

The two non-standard choices in this thesis are the **active-features mask** (mechanically dropping features that are constant in the training data, rather than leaving them in with a near-zero std that explodes at inference) and the **explicit FPR guardrail** in the training script that aborts export if the model would be unusably noisy. Both addressed real failures observed during testbed bring-up and are documented as engineering lessons rather than novel contributions.

---

## 6. Open Problems Relevant to This Thesis

The state of the art has converged on the framework but not on the answers to several questions that the thesis's testbed is well-placed to investigate further:

- **How much benign training data is enough?** Most published autoencoders train on hours of data; this thesis observed measurable FPR improvement going from 5 min to 30 min of capture, but the curve is unknown. A capture-duration sweep is a tractable extension.
- **Does ML add measurable value over a rule + statistical stack?** Several published evaluations skip the comparison. The benchmark report in this thesis records detection quality per stage, allowing a fair direct comparison and an honest answer for the simulated testbed.
- **What is the actual cost of multi-stage detection on commodity hardware?** Published latency numbers are usually for either FPGA implementations or fully ML-only pipelines. The latency CDF in this thesis's report provides a baseline for x86/Docker.
- **Generalisation across datasets.** The single most reproducible critique of CAN-IDS publications is that models trained on one dataset perform poorly on another. The testbed is set up so that swapping the training source (ECU simulator → captured ROAD subset → captured HCRL subset) is a single command — turning this into an evaluation is an obvious next experiment.

---

## 7. References

Inline links above are the primary sources. Consolidated list (alphabetical):

- Afify, K. K. et al. (2023). Achieving a Zero False Negative Rate Unsupervised Detection on Controller Area Network (CAN) Bus with LSTM-Based Autoencoder. ResearchGate. https://www.researchgate.net/publication/374879682
- Bao, M. et al. (2023). Intrusion Detection System CAN-Bus In-Vehicle Networks Based on the Statistical Characteristics of Attacks. *Sensors* 23(7):3554. https://www.mdpi.com/1424-8220/23/7/3554
- Bhat, R. & Sharma, V. (2024). Machine Learning-Based Intrusion Detection for Securing In-Vehicle CAN Bus Communication. *SN Computer Science*. https://link.springer.com/article/10.1007/s42979-024-03465-1
- Bosch GmbH (2019). SynCAN Dataset.
- Driss, M. et al. (2025). Cyber Attack Detection for Self-Driving Vehicle Networks Using Deep Autoencoder Algorithms. *PMC*. https://pmc.ncbi.nlm.nih.gov/articles/PMC10142967/
- Hanselmann, M. et al. (2024). CANet: An Unsupervised IDS for High Dimensional CAN Bus Data. (cited via surveys)
- HCRL (Hacking and Countermeasure Research Lab). Car-Hacking Dataset. https://ocslab.hksecurity.net/Datasets/car-hacking-dataset
- Khandelwal, S. et al. (2024). Real-time zero-day Intrusion Detection System for Automotive Controller Area Network on FPGAs. *arXiv:2401.10724*. https://arxiv.org/abs/2401.10724
- Khandelwal, S. et al. (2024). A Lightweight FPGA-based IDS-ECU Architecture for Automotive CAN. *arXiv:2401.12234*. https://arxiv.org/abs/2401.12234
- Lampe, B. & Meng, W. (2023). AI-Based Intrusion Detection Systems for In-Vehicle Networks: A Survey. *ACM Computing Surveys*. https://dl.acm.org/doi/10.1145/3570954
- Longari, S. et al. (2020). CANnolo: An Anomaly Detection System Based on LSTM Autoencoders for Controller Area Network. *IEEE Transactions on Intelligent Vehicles*. https://ieeexplore.ieee.org/document/9262960
- Mehedi, S. T. et al. (2023). A Comprehensive Analysis of Datasets for Automotive Intrusion Detection Systems. *CMC*. https://www.techscience.com/cmc/v76n3/54350/html
- Moriano, P. et al. (2024). Benchmarking Unsupervised Online IDS for Masquerade Attacks in CAN. *arXiv:2406.13778*. https://arxiv.org/abs/2406.13778
- Özdemir, Ö. et al. (2024). A Survey of Anomaly Detection in In-Vehicle Networks. *arXiv:2409.07505*. https://arxiv.org/abs/2409.07505
- Park, J. & Choi, J. (2023). An Anomaly Detection Method Based on Multiple LSTM-Autoencoder Models for In-Vehicle Network. *Electronics* 12(17):3543. https://www.mdpi.com/2079-9292/12/17/3543
- Rajapaksha, S. et al. (2024). CAN-MIRGU: A Comprehensive CAN Bus Attack Dataset from Moving Vehicles for IDS Evaluation. *VehicleSec / NDSS*. https://www.ndss-symposium.org/wp-content/uploads/vehiclesec2024-43-paper.pdf
- Stachowski, S. et al. (2024). can-train-and-test: A curated CAN dataset for automotive intrusion detection. *Computers & Security*. https://www.sciencedirect.com/science/article/pii/S0167404824000786
- Verma, M. et al. (2024). A comprehensive guide to CAN IDS data and introduction of the ROAD dataset. *PLOS ONE*. https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0296879
- Verma, M. et al. (2021). Time-Based CAN Intrusion Detection Benchmark. *arXiv:2101.05781*. https://arxiv.org/abs/2101.05781
- Wu, X. et al. (2025). A Survey of Learning-Based Intrusion Detection Systems for In-Vehicle Network. *arXiv:2505.11551*. https://arxiv.org/abs/2505.11551
