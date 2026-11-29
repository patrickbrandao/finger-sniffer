Commit `v0.5.2-139-g2f65b32`, início 2026-11-28T23:22:27Z, 100 novas/s, até 400 simultâneas (máx. visto 400), vida 3.8s, 3 trocas, 5m0s com 30s de aquecimento descartado, mix h3=1, origem mac; 29588 abertas, 412 puladas.

| Meta | Métrica | Alvo | Medido | Resultado |
| --- | --- | --- | --- | --- |
| RNF-02 | atraso do feed /ws (p99) | < 1000 ms | p50 1988 / p95 5094 / p99 8385 / máx 9858 ms (n=198576) | **falhou** |
| RNF-02* | atraso do feed /ws sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 1988 / p95 5094 / p99 8385 / máx 9858 ms (n=198572) | **falhou** |
| RNF-02 | stream.dropped /ws | 0 | 179 avisos, 73756 eventos | **falhou** |
| RNF-02 | atraso do feed /sse (p99) | < 1000 ms | p50 1801 / p95 4606 / p99 8590 / máx 11351 ms (n=203466) | **falhou** |
| RNF-02* | atraso do feed /sse sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 1801 / p95 4606 / p99 8590 / máx 11351 ms (n=203462) | **falhou** |
| RNF-02 | stream.dropped /sse | 0 | 153 avisos, 67165 eventos | **falhou** |
| RNF-03 | GET /connections/{id} no cliente (p95) | < 100 ms | p50 71.9 / p95 247.2 / p99 637.9 / máx 3705.9 ms (n=996) | **falhou** |
| RNF-03 | GET /probes/{id} no cliente (p95) | < 100 ms | p50 79.9 / p95 298.5 / p99 662.1 / máx 4116.1 ms (n=996) | **falhou** |
| RNF-03 | erros na amostragem da API | 0 | 0 | passou |
| RNF-04 | TCP: fim no cliente → connection.closed (p95) | ≤ 500 ms | p50 0 / p95 0 / p99 0 / máx 0 ms (n=0) | **falhou** |
| RNF-04 | QUIC: CONNECTION_CLOSE no cliente → connection.closed (p95) | ≤ 500 ms | p50 2137 / p95 5922 / p99 9161 / máx 32833 ms (n=23263) | **falhou** |
| RNF-01 | probes sem registro | 0 | 0 de 29584 (feed ws 21721, sse 22303, só API 3829) | passou |
| RNF-01 | registros degraded da carga | 0 | 0 | passou |
| RNF-01 | conexões com erro no cliente | 0 | 4 de 29588 | **falhou** |
| RNF-01 | conexões puladas pelo teto do gerador | 0 | 412 | **falhou** |
| RNF-01 | dropped_events_total (todos os serviços, Δ) | 0 | 0 | passou |
| RNF-01 | kernel_drops do capture (Δ) | 0 | 0 | passou |
| RNF-01 | health: serviços fora de ok (amostras) | 0 | 1 | **falhou** |
| — | versão estável durante a medição (versions_match) | 1 versão | v0.5.2-139-g2f65b32 | passou |
| RNF-01 | RAM por unit: anon máx (memory.current máx) / MemoryMax, MiB | anon < MemoryMax | capture 11 (13)/512, web 101 (103)/768, raw 7 (9)/256, dns 6 (7)/256, store 278 (2610)/6144, nats 317 (320)/1024, bot 276 (278)/1024, slice 978 (3377)/10240 | passou |
| ADR 0045 | memory.events do store: max / oom_kill (Δ na medição) | 0 / 0 | 0 / 0 | passou |
| RNF-01 | cpu.stat nr_throttled por unit (Δ na medição) | 0 em todas | capture 0, web 0, raw 0, dns 0, store 0, nats 0 | passou |
| RNF-02 (018) | bot: nr_throttled / memory.events max / oom_kill (Δ na medição) | — / 0 / 0 | 0 / 0 / 0 | passou |
| RNF-01 | CPU do host (média / p95 / máx) | informativo | 11.6 / 14.0 / 23.7 % do host (steal médio 0.0); 185 / 223 / 379 % de um núcleo (16 vCPU) | passou |
| — | conntrack -S (Δ antes → depois: drop, insert_failed, early_drop, error) | informativo | drop 0, insert_failed 0, early_drop 0, error 0 | passou |
| RNF-05 | idade (pelo início) do registro mais antigo durante a carga | informativo | 719 s (retenção 600 s) | passou |
| RNF-05 | expurgo depois da retenção | 20 primeiros 404; ~9 min ainda 200 | antigos: 0 sumiram, 0 ficaram; ~9 min: 0 presentes, 0 sumiram | **falhou** |
| RNF-07 | maior frame capturado (capture_max_frame_bytes) | ≤ 1514 | 1514 | passou |
| RNF-07 | offload_suspect (Δ capture, registros amostrados) | 0 | 0 / 0 de 996 | passou |
| ADR 0046 | falhas do gerador (erro no cliente, puladas) pelo critério do item 2 | sem falha ou falha do cliente aceita | falha do cliente aceita | passou |

CPU (% de um núcleo) e RAM por unit (cgroup, a cada 1 s, sem o aquecimento):

| Unit | CPU média % | CPU p95 % | CPU máx % | RAM máx MiB | anon máx MiB | shmem máx MiB | MemoryMax MiB | Δ nr_throttled | Δ memory.events max / oom_kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| capture | 3.7 | 4.3 | 5.0 | 13 | 11 | 0 | 512 | 0 | 0 / 0 |
| web | 65.6 | 77.3 | 126.9 | 103 | 101 | 0 | 768 | 0 | 0 / 0 |
| raw | 0.1 | 0.1 | 0.5 | 9 | 7 | 0 | 256 | 0 | 0 / 0 |
| dns | 0.1 | 0.1 | 0.2 | 7 | 6 | 0 | 256 | 0 | 0 / 0 |
| store | 47.8 | 61.6 | 117.5 | 2610 | 278 | 2324 | 6144 | 0 | 0 / 0 |
| nats | 13.4 | 16.2 | 24.3 | 320 | 317 | 0 | 1024 | 0 | 0 / 0 |
| bot | 46.2 | 53.0 | 115.7 | 278 | 276 | 0 | 1024 | 0 | 0 / 0 |
| slice | 176.9 | 211.3 | 374.2 | 3377 | 978 | 2363 | 10240 | 0 | 0 / 0 |

Decomposição (ms; histogramas do store por diferença aquecimento → fim, interpolados nos buckets):

| Etapa | p50 | p95 | p99 |
| --- | --- | --- | --- |
| api GET /api/v1/connections/{conn_id} (servidor) | 0.5 | 1.0 | 1.8 |
| api GET /api/v1/probes/{id} (servidor) | 0.7 | 1.8 | 2.0 |
| cliente /ws (ts → chegada) | 1988.5 | 5093.8 | 8385.1 |
| ingest_lag (ts → commit) | 83.0 | 151.8 | 157.9 |
| live_delay (ts → envio ao cliente) | 660.3 | 2782.2 | 5467.4 |
| record_ready{close} (fim → gravado) | 89.3 | 245.2 | 302.0 |
| record_ready{idle} (fim → gravado) | 7505.9 | 10000.0 | 10000.0 |
| record_ready{quic_close} (fim → gravado) | 150.4 | 299.2 | 313.5 |

Atraso do feed por tipo de evento (/ws, ms):

| kind | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| @fact | 198572 | 1988 | 5094 | 8385 | 9858 |
| connection.closed | 19448 | 2051 | 5581 | 8533 | 9726 |
| connection.opened | 20151 | 1987 | 5856 | 8391 | 9646 |
| connection.updated | 99110 | 2002 | 5036 | 8385 | 9858 |
| connection.updated/http1.0 | 1 | 1333 | 1333 | 1333 | 1333 |
| connection.updated/quic | 2 | 3853 | 3957 | 3957 | 3957 |
| connection.updated/quic/h3 | 99102 | 2002 | 5036 | 8385 | 9858 |
| connection.updated/raw | 4 | 695 | 1938 | 1938 | 1938 |
| connection.updated/tcp | 1 | 1127 | 1127 | 1127 | 1127 |
| http.request | 59472 | 1949 | 4944 | 8350 | 9640 |
| packet.stray | 395 | 2170 | 4626 | 8364 | 9305 |

Registro a partir de `data.ended` (último pacote) → connection.closed (ms):

| L4 | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| quic | 23263 | 2109 | 5851 | 8601 | 27128 |

Conexões por tipo:

| tipo | abertas | ok | degraded | proto no registro | erros |
| --- | --- | --- | --- | --- | --- |
| h3 | 29588 | 29584 | 0 | quic/h3=25756 | 1× Get "https://ld4kmxfaqkweqn4c.finger-west-01.badblock.net.br:8443/p/ld4kmxfaqkweqn4c/": context deadline exceeded; 1× Get "https://ldag0mfv4jz16w0o.finger-west-01.badblock.net.br:8443/p/ldag0mfv4jz16w0o/": context deadline exceeded (Clien; 1× Get "https://ldf7w5e41nspfua5.finger-west-01.badblock.net.br:8443/p/ldf7w5e41nspfua5/": context deadline exceeded (Clien; 1× Get "https://ldszinmgrm95egra.finger-west-01.badblock.net.br:8443/p/ldszinmgrm95egra/": context deadline exceeded (Clien |

Falhas do gerador (ADR 0046 item 2): 4 conexões com erro no cliente, 412 puladas pelo teto → **falha do cliente aceita**.

| Condição | Medido | Atende |
| --- | --- | --- |
| modo degradado desligado (degraded 0) | 0 | sim |
| kernel_drops sem crescer | 0 | sim |
| flows_dropped sem crescer | 0 | sim |
| conntrack -S drop/insert_failed/early_drop sem crescer | 0 / 0 / 0 | sim |
| nr_throttled sem crescer (units do espelho) | 0 em todas | sim |
| backlog do ingest < 1 s | máx 0.13 s (54 amostras) | sim |
| erros concentrados num caminho do cliente, não num serviço | 100% em udp/ipv6 | sim |

Erros no cliente por caminho (família/transporte) e tipo:

| Caminho | Tipo | Serviço | Erros |
| --- | --- | --- | --- |
| udp/ipv6 | h3 | web | 4 |

Outros contadores (Δ durante a medição):

- `capture_kernel_drops_total`: 0
- `capture_kernel_packets_total`: 1013443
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
- `fs_store_live_dropped_total`: 129604
- `store_late_packets_total`: 126
- `store_stray_total`: 879

Relógio: servidor − local 6.90717ms no início, 1.501987ms no fim (ida e volta do ssh 18.560417ms).
Deslocamento acompanhado a cada 15 s (35 de 36 medições aceitas): 1.501987ms a 13.892832ms; o atraso do feed usa o vigente na chegada, o RNF-04 é medido só no relógio local.

**Há metas que falharam.**
