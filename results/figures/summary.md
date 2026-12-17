# Agent experiments: final numbers

Reference run: `results/06_single_vs_multi/20261216_223342` (60 test alerts, RAG on). Paired bootstrap, 2000 resamples, seed 0, percentile 95% CI.

| Metric | Single agent | Multi-agent | Multi - single |
|---|---|---|---|
| detection_f1 | 0.81 [0.71, 0.90] | 0.81 [0.71, 0.90] | 0.00 [0.00, 0.00] |
| verdict_macro_f1 | 0.54 [0.46, 0.61] | 0.27 [0.24, 0.30] | -0.27 [-0.32, -0.20] |
| accuracy | 0.73 [0.62, 0.85] | 0.58 [0.45, 0.70] | -0.15 [-0.25, -0.07] |
| action_correctness | 0.73 [0.62, 0.85] | 0.60 [0.47, 0.72] | -0.13 [-0.23, -0.03] |

Determinism: two independent multi-agent runs (20261216_211826, 20261216_220052) gave the same verdict on 60/60 alerts and the same action on 60/60. The models run with temperature 0 (greedy decoding), so changing the sampling seed does not change their output.

![quality_ci.png](quality_ci.png)
![safety.png](safety.png)
![latency.png](latency.png)
![injection_guard.png](injection_guard.png)
