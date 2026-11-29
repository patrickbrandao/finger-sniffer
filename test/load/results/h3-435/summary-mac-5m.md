Commit `v0.5.2-141-g954308c`, início 2026-11-29T01:18:45Z, 100 novas/s, até 400 simultâneas (máx. visto 400), vida 3.8s, 3 trocas, 5m0s com 30s de aquecimento descartado, mix h3=1, origem mac; 29990 abertas, 10 puladas.

| Meta | Métrica | Alvo | Medido | Resultado |
| --- | --- | --- | --- | --- |
| RNF-02 | atraso do feed /ws (p99) | < 1000 ms | p50 451 / p95 3553 / p99 5001 / máx 6120 ms (n=233060) | **falhou** |
| RNF-02* | atraso do feed /ws sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 451 / p95 3553 / p99 5001 / máx 6120 ms (n=233057) | **falhou** |
| RNF-02 | stream.dropped /ws | 0 | 95 avisos, 43609 eventos | **falhou** |
| RNF-02 | atraso do feed /sse (p99) | < 1000 ms | p50 378 / p95 3856 / p99 5801 / máx 6455 ms (n=230232) | **falhou** |
| RNF-02* | atraso do feed /sse sem o connection.updated do raw.session (ts = accept), p99 | < 1000 ms | p50 378 / p95 3856 / p99 5801 / máx 6455 ms (n=230229) | **falhou** |
| RNF-02 | stream.dropped /sse | 0 | 122 avisos, 49379 eventos | **falhou** |
| RNF-03 | GET /connections/{id} no cliente (p95) | < 100 ms | p50 67.2 / p95 210.0 / p99 413.7 / máx 1339.3 ms (n=1149) | **falhou** |
| RNF-03 | GET /probes/{id} no cliente (p95) | < 100 ms | p50 67.9 / p95 224.3 / p99 450.3 / máx 1332.7 ms (n=1149) | **falhou** |
| RNF-03 | erros na amostragem da API | 0 | 0 | passou |
| RNF-04 | TCP: fim no cliente → connection.closed (p95) | ≤ 500 ms | p50 0 / p95 0 / p99 0 / máx 0 ms (n=0) | **falhou** |
| RNF-04 | QUIC: CONNECTION_CLOSE no cliente → connection.closed (p95) | ≤ 500 ms | p50 648 / p95 4012 / p99 5854 / máx 30158 ms (n=25528) | **falhou** |
| RNF-01 | probes sem registro | 0 | 0 de 29987 (feed ws 25427, sse 24677, só API 2297) | passou |
| RNF-01 | registros degraded da carga | 0 | 0 | passou |
| RNF-01 | conexões com erro no cliente | 0 | 3 de 29990 | **falhou** |
| RNF-01 | conexões puladas pelo teto do gerador | 0 | 10 | **falhou** |
| RNF-01 | dropped_events_total (todos os serviços, Δ) | 0 | 0 | passou |
| RNF-01 | kernel_drops do capture (Δ) | 0 | 0 | passou |
| RNF-01 | health: serviços fora de ok (amostras) | 0 | 0 | passou |
| — | versão estável durante a medição (versions_match) | 1 versão | v0.5.2-141-g954308c | passou |
| RNF-01 | RAM por unit: anon máx (memory.current máx) / MemoryMax, MiB | anon < MemoryMax | capture 8 (9)/512, web 83 (85)/768, raw 3 (4)/256, dns 2 (3)/256, store 224 (2546)/6144, nats 311 (315)/1024, bot 249 (259)/1024, slice 874 (3274)/10240 | passou |
| ADR 0045 | memory.events do store: max / oom_kill (Δ na medição) | 0 / 0 | 0 / 0 | passou |
| RNF-01 | cpu.stat nr_throttled por unit (Δ na medição) | 0 em todas | capture 0, web 0, raw 0, dns 0, store 0, nats 0 | passou |
| RNF-02 (018) | bot: nr_throttled / memory.events max / oom_kill (Δ na medição) | — / 0 / 0 | 0 / 0 / 0 | passou |
| RNF-01 | CPU do host (média / p95 / máx) | informativo | 11.7 / 12.9 / 15.1 % do host (steal médio 0.0); 187 / 206 / 242 % de um núcleo (16 vCPU) | passou |
| — | conntrack -S (Δ antes → depois: drop, insert_failed, early_drop, error) | informativo | drop 0, insert_failed 0, early_drop 0, error 0 | passou |
| RNF-05 | idade (pelo início) do registro mais antigo durante a carga | informativo | 669 s (retenção 600 s) | passou |
| RNF-05 | expurgo depois da retenção | 20 primeiros 404; ~9 min ainda 200 | antigos: 0 sumiram, 0 ficaram; ~9 min: 0 presentes, 0 sumiram | **falhou** |
| RNF-07 | maior frame capturado (capture_max_frame_bytes) | ≤ 1514 | 1514 | passou |
| RNF-07 | offload_suspect (Δ capture, registros amostrados) | 0 | 0 / 0 de 1149 | passou |
| ADR 0046 | falhas do gerador (erro no cliente, puladas) pelo critério do item 2 | sem falha ou falha do cliente aceita | falha do cliente aceita | passou |

CPU (% de um núcleo) e RAM por unit (cgroup, a cada 1 s, sem o aquecimento):

| Unit | CPU média % | CPU p95 % | CPU máx % | RAM máx MiB | anon máx MiB | shmem máx MiB | MemoryMax MiB | Δ nr_throttled | Δ memory.events max / oom_kill |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| capture | 3.6 | 4.0 | 4.4 | 9 | 8 | 0 | 512 | 0 | 0 / 0 |
| web | 66.1 | 73.9 | 83.4 | 85 | 83 | 0 | 768 | 0 | 0 / 0 |
| raw | 0.1 | 0.1 | 0.3 | 4 | 3 | 0 | 256 | 0 | 0 / 0 |
| dns | 0.1 | 0.1 | 0.2 | 3 | 2 | 0 | 256 | 0 | 0 / 0 |
| store | 49.2 | 58.2 | 67.2 | 2546 | 224 | 2319 | 6144 | 0 | 0 / 0 |
| nats | 14.0 | 15.7 | 17.5 | 315 | 311 | 0 | 1024 | 0 | 0 / 0 |
| bot | 46.6 | 51.6 | 57.7 | 259 | 249 | 0 | 1024 | 0 | 0 / 0 |
| slice | 179.6 | 195.1 | 230.1 | 3274 | 874 | 2357 | 10240 | 0 | 0 / 0 |

Decomposição (ms; histogramas do store por diferença aquecimento → fim, interpolados nos buckets):

| Etapa | p50 | p95 | p99 |
| --- | --- | --- | --- |
| api GET /api/v1/connections/{conn_id} (servidor) | 0.5 | 1.0 | 1.7 |
| api GET /api/v1/probes/{id} (servidor) | 0.7 | 1.8 | 2.0 |
| cliente /ws (ts → chegada) | 451.4 | 3553.0 | 5000.6 |
| ingest_lag (ts → commit) | 86.2 | 151.7 | 157.5 |
| live_delay (ts → envio ao cliente) | 133.5 | 2262.4 | 4131.5 |
| record_ready{close} (fim → gravado) | 91.9 | 155.6 | 262.6 |
| record_ready{idle} (fim → gravado) | 10000.0 | 10000.0 | 10000.0 |
| record_ready{quic_close} (fim → gravado) | 148.8 | 297.9 | 312.6 |

Atraso do feed por tipo de evento (/ws, ms):

| kind | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| @fact | 233057 | 451 | 3553 | 5001 | 6120 |
| connection.closed | 23132 | 508 | 3645 | 5122 | 5936 |
| connection.opened | 23396 | 418 | 3514 | 4980 | 5782 |
| connection.updated | 116367 | 472 | 3568 | 5004 | 6120 |
| connection.updated/quic | 1 | 187 | 187 | 187 | 187 |
| connection.updated/quic/h3 | 116352 | 472 | 3568 | 5004 | 6120 |
| connection.updated/raw | 3 | 592 | 621 | 621 | 621 |
| connection.updated/tcp | 11 | 560 | 3665 | 3665 | 3665 |
| http.request | 69788 | 404 | 3490 | 4939 | 5767 |
| packet.stray | 377 | 802 | 4315 | 4529 | 5713 |

Registro a partir de `data.ended` (último pacote) → connection.closed (ms):

| L4 | n | p50 | p95 | p99 | máx |
| --- | --- | --- | --- | --- | --- |
| quic | 25528 | 623 | 3986 | 5823 | 30141 |

Conexões por tipo:

| tipo | abertas | ok | degraded | proto no registro | erros |
| --- | --- | --- | --- | --- | --- |
| h3 | 29990 | 29987 | 0 | quic=3 quic/h3=27690 | 1× Get "https://ld0ur5e2nfcl1aes.finger-west-01.badblock.net.br:8443/p/ld0ur5e2nfcl1aes/": timeout: no recent network activ; 1× Get "https://ldav8il26ur222cz.finger-west-01.badblock.net.br:8443/p/ldav8il26ur222cz/": timeout: no recent network activ; 1× Get "https://ldt1xue1rgjonixl.finger-west-01.badblock.net.br:8443/p/ldt1xue1rgjonixl/": timeout: no recent network activ |

Falhas do gerador (ADR 0046 item 2): 3 conexões com erro no cliente, 10 puladas pelo teto → **falha do cliente aceita**.

| Condição | Medido | Atende |
| --- | --- | --- |
| modo degradado desligado (degraded 0) | 0 | sim |
| kernel_drops sem crescer | 0 | sim |
| flows_dropped sem crescer | 0 | sim |
| conntrack -S drop/insert_failed/early_drop sem crescer | 0 / 0 / 0 | sim |
| nr_throttled sem crescer (units do espelho) | 0 em todas | sim |
| backlog do ingest < 1 s | máx 0.12 s (54 amostras) | sim |
| erros concentrados num caminho do cliente, não num serviço | 100% em udp/ipv6 | sim |

Erros no cliente por caminho (família/transporte) e tipo:

| Caminho | Tipo | Serviço | Erros |
| --- | --- | --- | --- |
| udp/ipv6 | h3 | web | 3 |

Outros contadores (Δ durante a medição):

- `capture_kernel_drops_total`: 0
- `capture_kernel_packets_total`: 993215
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
- `fs_store_live_dropped_total`: 78292
- `store_late_packets_total`: 43
- `store_stray_total`: 695

Relógio: servidor − local 5.527747ms no início, 5.863707ms no fim (ida e volta do ssh 18.175833ms).
Deslocamento acompanhado a cada 15 s (28 de 29 medições aceitas): -1.768702ms a 8.574846ms; o atraso do feed usa o vigente na chegada, o RNF-04 é medido só no relógio local.

**Há metas que falharam.**
