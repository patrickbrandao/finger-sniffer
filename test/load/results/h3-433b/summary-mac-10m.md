Commit `v0.5.2-139-g2f65b32`, início 2026-11-28T23:33:18Z, 100 novas/s, até 400 simultâneas (máx. visto 400), vida 3.8s, 3 trocas, 10m0s com 30s de aquecimento descartado, mix h3=1, origem mac; 59795 abertas, 205 puladas.

| Meta | Métrica | Alvo | Medido | Resultado |
| --- | --- | --- | --- | --- |
| RNF-02 | atraso do feed /ws (p99) | < 1000 ms | p50 1478 / p95 5155 / p99 8393 / máx 13300 ms (n=412449) | **falhou** |
| RNF-02* | atraso do feed /ws sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 1478 / p95 5155 / p99 8393 / máx 13300 ms (n=412443) | **falhou** |
| RNF-02 | stream.dropped /ws | 0 | 286 avisos, 157291 eventos | **falhou** |
| RNF-02 | atraso do feed /sse (p99) | < 1000 ms | p50 1944 / p95 5944 / p99 10585 / máx 13876 ms (n=400029) | **falhou** |
| RNF-02* | atraso do feed /sse sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 1944 / p95 5944 / p99 10585 / máx 13876 ms (n=400026) | **falhou** |
| RNF-02 | stream.dropped /sse | 0 | 325 avisos, 169695 eventos | **falhou** |
| RNF-03 | GET /connections/{id} no cliente (p95) | < 100 ms | p50 84.0 / p95 302.2 / p99 742.8 / máx 4570.1 ms (n=2027) | **falhou** |
| RNF-03 | GET /probes/{id} no cliente (p95) | < 100 ms | p50 85.6 / p95 290.3 / p99 771.1 / máx 4268.9 ms (n=2027) | **falhou** |
| RNF-03 | erros na amostragem da API | 0 | 0 | passou |
| RNF-04 | TCP: fim no cliente → connection.closed (p95) | ≤ 500 ms | p50 0 / p95 0 / p99 0 / máx 0 ms (n=0) | **falhou** |
| RNF-04 | QUIC: CONNECTION_CLOSE no cliente → connection.closed (p95) | ≤ 500 ms | p50 1781 / p95 5817 / p99 10255 / máx 42725 ms (n=48127) | **falhou** |
| RNF-01 | probes sem registro | 0 | 1441 de 59791 (feed ws 43557, sse 41842, só API 7603) | **falhou** |
| RNF-01 | registros degraded da carga | 0 | 0 | passou |
| RNF-01 | conexões com erro no cliente | 0 | 4 de 59795 | **falhou** |
| RNF-01 | conexões puladas pelo teto do gerador | 0 | 205 | **falhou** |
| RNF-01 | dropped_events_total (todos os serviços, Δ) | 0 | 0 | passou |
| RNF-01 | kernel_drops do capture (Δ) | 0 | 0 | passou |
| RNF-01 | health: serviços fora de ok (amostras) | 0 | 0 | passou |
| — | versão estável durante a medição (versions_match) | 1 versão | v0.5.2-139-g2f65b32 | passou |
| RNF-01 | RAM por unit: anon máx (memory.current máx) / MemoryMax, MiB | anon < MemoryMax | capture 11 (13)/512, web 93 (95)/768, raw 7 (9)/256, dns 6 (7)/256, store 286 (3423)/6144, nats 319 (322)/1024, bot 495 (497)/1024, slice 1204 (4410)/10240 | passou |
| ADR 0045 | memory.events do store: max / oom_kill (Δ na medição) | 0 / 0 | 0 / 0 | passou |
| RNF-01 | cpu.stat nr_throttled por unit (Δ na medição) | 0 em todas | capture 0, web 0, raw 0, dns 0, store 0, nats 0 | passou |
| RNF-02 (018) | bot: nr_throttled / memory.events max / oom_kill (Δ na medição) | — / 0 / 0 | 61 / 0 / 0 | passou |
| RNF-01 | CPU do host (média / p95 / máx) | informativo | 11.8 / 13.8 / 18.6 % do host (steal médio 0.0); 189 / 220 / 298 % de um núcleo (16 vCPU) | passou |
| — | conntrack -S (Δ antes → depois: drop, insert_failed, early_drop, error) | informativo | drop 0, insert_failed 0, early_drop 0, error 0 | passou |
| RNF-05 | idade (pelo início) do registro mais antigo durante a carga | informativo | 725 s (retenção 600 s) | passou |
| RNF-05 | expurgo depois da retenção | 20 primeiros 404; ~9 min ainda 200 | antigos: 0 sumiram, 0 ficaram; ~9 min: 0 presentes, 0 sumiram | **falhou** |
| RNF-07 | maior frame capturado (capture_max_frame_bytes) | ≤ 1514 | 1514 | passou |
| RNF-07 | offload_suspect (Δ capture, registros amostrados) | 0 | 0 / 0 de 2027 | passou |
| ADR 0046 | falhas do gerador (erro no cliente, puladas) pelo critério do item 2 | sem falha ou falha do cliente aceita | falha do cliente aceita | passou |

CPU (% de um núcleo) e RAM por unit (cgroup, a cada 1 s, sem o aquecimento):

| Unit | CPU média % | CPU p95 % | CPU máx % | RAM máx MiB | anon máx MiB | shmem máx MiB | MemoryMax MiB | Δ nr_throttled | Δ memory.events max / oom_kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| capture | 3.7 | 4.2 | 5.3 | 13 | 11 | 0 | 512 | 0 | 0 / 0 |
| web | 66.2 | 77.2 | 106.6 | 95 | 93 | 0 | 768 | 0 | 0 / 0 |
| raw | 0.1 | 0.1 | 0.3 | 9 | 7 | 0 | 256 | 0 | 0 / 0 |
| dns | 0.1 | 0.1 | 0.2 | 7 | 6 | 0 | 256 | 0 | 0 / 0 |
| store | 50.3 | 62.7 | 86.6 | 3423 | 286 | 3130 | 6144 | 0 | 0 / 0 |
| nats | 13.5 | 15.7 | 21.3 | 322 | 319 | 0 | 1024 | 0 | 0 / 0 |
| bot | 46.9 | 59.6 | 82.4 | 497 | 495 | 0 | 1024 | 61 | 0 / 0 |
| slice | 180.6 | 209.5 | 284.1 | 4410 | 1204 | 3168 | 10240 | 0 | 0 / 0 |

Decomposição (ms; histogramas do store por diferença aquecimento → fim, interpolados nos buckets):

| Etapa | p50 | p95 | p99 |
| --- | --- | --- | --- |
| api GET /api/v1/connections/{conn_id} (servidor) | 0.5 | 1.0 | 1.8 |
| api GET /api/v1/probes/{id} (servidor) | 0.7 | 1.9 | 2.0 |
| cliente /ws (ts → chegada) | 1477.6 | 5155.3 | 8393.4 |
| ingest_lag (ts → commit) | 83.0 | 151.6 | 157.7 |
| live_delay (ts → envio ao cliente) | 599.5 | 3345.9 | 6787.7 |
| record_ready{close} (fim → gravado) | 91.9 | 155.6 | 262.6 |
| record_ready{idle} (fim → gravado) | 10000.0 | 10000.0 | 10000.0 |
| record_ready{quic_close} (fim → gravado) | 151.0 | 298.6 | 312.7 |

Atraso do feed por tipo de evento (/ws, ms):

| kind | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| @fact | 412443 | 1478 | 5155 | 8393 | 13300 |
| connection.closed | 40711 | 1536 | 5271 | 8407 | 12984 |
| connection.opened | 41475 | 1459 | 5181 | 8344 | 12904 |
| connection.updated | 206114 | 1492 | 5142 | 8667 | 13297 |
| connection.updated/quic | 2 | 156 | 2819 | 2819 | 2819 |
| connection.updated/quic/h3 | 206084 | 1492 | 5142 | 8674 | 13297 |
| connection.updated/raw | 6 | 2596 | 4223 | 4223 | 4223 |
| connection.updated/tcp | 22 | 152 | 2146 | 2657 | 2657 |
| dns.query | 2 | 4091 | 4204 | 4204 | 4204 |
| http.request | 123389 | 1429 | 5105 | 8354 | 13300 |
| packet.stray | 758 | 2193 | 6471 | 7099 | 10331 |

Registro a partir de `data.ended` (último pacote) → connection.closed (ms):

| L4 | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| quic | 48127 | 1748 | 5730 | 10080 | 30944 |

Conexões por tipo:

| tipo | abertas | ok | degraded | proto no registro | erros |
| --- | --- | --- | --- | --- | --- |
| h3 | 59795 | 59791 | 0 | quic=4 quic/h3=50747 | 1× Get "https://ld016bqw0d2yi0zx.finger-west-01.badblock.net.br:8443/p/ld016bqw0d2yi0zx/": timeout: no recent network activ; 1× Get "https://ld2a7cm7viz2rcfq.finger-west-01.badblock.net.br:8443/p/ld2a7cm7viz2rcfq/": timeout: no recent network activ; 1× Get "https://ldiywya24yvgxs86.finger-west-01.badblock.net.br:8443/p/ldiywya24yvgxs86/": timeout: no recent network activ; 1× Get "https://ldokaikcqd857m7e.finger-west-01.badblock.net.br:8443/p/ldokaikcqd857m7e/": timeout: no recent network activ |

Falhas do gerador (ADR 0046 item 2): 4 conexões com erro no cliente, 205 puladas pelo teto → **falha do cliente aceita**.

| Condição | Medido | Atende |
| --- | --- | --- |
| modo degradado desligado (degraded 0) | 0 | sim |
| kernel_drops sem crescer | 0 | sim |
| flows_dropped sem crescer | 0 | sim |
| conntrack -S drop/insert_failed/early_drop sem crescer | 0 / 0 / 0 | sim |
| nr_throttled sem crescer (units do espelho) | 0 em todas | sim |
| backlog do ingest < 1 s | máx 0.13 s (114 amostras) | sim |
| erros concentrados num caminho do cliente, não num serviço | 100% em udp/ipv6 | sim |

Erros no cliente por caminho (família/transporte) e tipo:

| Caminho | Tipo | Serviço | Erros |
| --- | --- | --- | --- |
| udp/ipv6 | h3 | web | 4 |

Outros contadores (Δ durante a medição):

- `capture_kernel_drops_total`: 0
- `capture_kernel_packets_total`: 2174225
- `capture_queue_freezes_total`: 0
- `capture_truncated_total`: 0
- `dropped_events_total/bot`: 0
- `dropped_events_total/capture`: 0
- `dropped_events_total/dns`: 0
- `dropped_events_total/raw`: 0
- `dropped_events_total/store`: 0
- `dropped_events_total/web`: 0
- `fs_store_connections_degraded_total`: 0
- `fs_store_flows_dropped_total`: 0
- `fs_store_live_dropped_total`: 326850
- `store_late_packets_total`: 46
- `store_stray_total`: 2823

Relógio: servidor − local 2.169832ms no início, 4.536264ms no fim (ida e volta do ssh 18.620083ms).
Deslocamento acompanhado a cada 15 s (71 de 75 medições aceitas): -2.527315ms a 4.942446ms; o atraso do feed usa o vigente na chegada, o RNF-04 é medido só no relógio local.

**Há metas que falharam.**
