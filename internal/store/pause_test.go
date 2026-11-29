package store

import "testing"

// Testes da task 435: conexão h3 do Mac dividida na volta de uma pausa do cliente (rodada da task 433). O resto da
// conexão que chega depois da pausa vai ao registro dela pela identidade (CIDs dos pacotes, dcid_hex dos eventos),
// mesmo com outro fluxo já aberto na porta ou com o registro já gravado.

var (
	dcidC     = []byte{0xcc, 0x73, 0xe9, 0x26, 0x2b, 0xe2, 0x45, 0x72}
	dcidX     = []byte{0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14}
	issuedCID = []byte{0x1d, 0x1d, 0x1d, 0x1d, 0x05, 0x06, 0x07, 0x08} // emitido em NEW_CONNECTION_ID (cifrado)
)

// shortTo é um pacote de cabeçalho curto (1-RTT) com o DCID dado e n bytes depois dele.
func shortTo(dcid []byte, n int) []byte {
	return append(append([]byte{0x43}, dcid...), make([]byte, n)...)
}

// segmentsOf devolve os segmentos do cliente e do espelho no registro gravado.
func segmentsOf(t *testing.T, in *Ingestor, id string) (cli, srv int) {
	t.Helper()
	r := recordOf(t, in, id)
	return r.Totals.In.Segments, r.Totals.Out.Segments
}

// TestQUICPauseOrphanThenAccepted: caso da porta 52841. O 2º datagrama do ClientHello fica parado na pausa do
// cliente, o web desiste do Initial e publica o órfão (handshake_failed, sem probe), que fecha o fluxo; depois da
// pausa o resto do ClientHello chega, o quic-go aceita a conexão (pedido de conn_id) e os eventos dela vêm com o
// mesmo DCID. Antes da correção, os pacotes ficavam num registro quic sem probe e os eventos num registro só de
// eventos com o conn_id reservado; os pacotes além da folga dos tardios abriam um terceiro.
func TestQUICPauseOrphanThenAccepted(t *testing.T) {
	in, db := newTestIngestor(t, nil)
	runAt(t, in, 1_500, udpBatch(quicClient, quicMirror, []udpPkt{
		{1_459, true, sealedInitial(dcidC, dcidC, nil, 0, 1280)},
		{1_470, false, quicLong(0, nil, mirrorSCID, 100)},
	}))
	runAt(t, in, 3_100, h3OrphanEv(t, dcidC, 3_000))
	runAt(t, in, 4_100) // fim depois da folga de fechamento (FS_TCP_CLOSE_GRACE)
	if n := count(t, db, "SELECT count(*) FROM connections WHERE ended_ns IS NOT NULL"); n != 1 {
		t.Fatalf("orphan close must store the flow: %d", n)
	}
	if _, reserved, _ := in.flows.connID(protoUDP, quicClient, quicMirror, base+4_366e6, base+4_366e6); !reserved {
		t.Fatal("accept after the orphan must reserve a conn_id")
	}
	runAt(t, in, 4_450, udpBatch(quicClient, quicMirror, []udpPkt{
		{4_366, true, sealedInitial(dcidC, dcidC, nil, 1, 1280)},
		{4_376, false, quicLong(0, nil, mirrorSCID, 1200)},
		{4_377, false, quicLong(2, nil, mirrorSCID, 1000)},
		{4_400, true, sealedInitial(dcidC, mirrorSCID, nil, 2, 1200)},
		{4_405, true, shortTo(issuedCID, 60)},
		{4_420, false, quicShort(900)},
	}))
	runAt(t, in, 5_100, h3RequestsOf(t, dcidC, 4_989, probeA)...)
	// O resto da conexão, além da folga dos tardios contada do fim gravado.
	var tail []udpPkt
	for ms := 6_000; ms <= 10_000; ms += 1_000 {
		tail = append(tail, udpPkt{ms, true, shortTo(issuedCID, 40)}, udpPkt{ms + 30, false, quicShort(200)})
	}
	runAt(t, in, 10_100, udpBatch(quicClient, quicMirror, tail))
	runAt(t, in, 10_300, h3CloseEv(t, dcidC, 10_273, probeA))
	runAt(t, in, 400_000)
	got := wantProbes(t, db, []int{6}, probeA)
	if got[0].requests != 3 {
		t.Fatalf("requests %+v", got)
	}
	if cli, srv := segmentsOf(t, in, got[0].id); cli != 9 || srv != 9 {
		t.Fatalf("segments in/out %d/%d, want 9/9 (all packets in the record)", cli, srv)
	}
}

// TestQUICPauseSplitByNewInitial: casos das portas 49629, 52235 e 54843. A conexão faz o handshake e as 3
// requisições; na volta da pausa, um Initial novo na mesma porta (DCID X, primeiro de uma conexão) divide o fluxo
// e o resto da conexão anterior (cabeçalhos curtos com o CID que o cliente já usava) e o close dela chegam com X
// aberta. Antes da correção, X levava o resto e o close da anterior (probe dela, 0 requisição) e a anterior
// ficava com close timeout no último pacote antes da pausa.
func TestQUICPauseSplitByNewInitial(t *testing.T) {
	in, db := newTestIngestor(t, nil)
	first := []udpPkt{
		{0, true, quicInitialSCID(dcidA, nil)},
		{10, false, quicLong(0, nil, mirrorSCID, 1200)},
		{15, true, sealedInitial(dcidA, mirrorSCID, nil, 1, 1200)},
		{20, true, shortTo(issuedCID, 60)},
		{40, false, quicShort(900)},
	}
	for ms := 500; ms <= 2_000; ms += 500 {
		first = append(first, udpPkt{ms, true, shortTo(issuedCID, 40)}, udpPkt{ms + 30, false, quicShort(300)})
	}
	runAt(t, in, 2_200, append([]fakeMsg{udpBatch(quicClient, quicMirror, first)}, h3RequestsOf(t, dcidA, 30, probeA)...)...)
	// Volta da pausa: o Initial de X divide o fluxo.
	runAt(t, in, 4_260, udpBatch(quicClient, quicMirror, []udpPkt{
		{4_254, true, quicInitialSCID(dcidX, nil)},
		{4_258, false, quicLong(0, nil, []byte{0x5e, 1, 2, 3, 4, 5, 6, 7}, 1200)},
	}))
	var tail []udpPkt
	for ms := 4_270; ms <= 5_367; ms += 100 {
		tail = append(tail, udpPkt{ms, true, shortTo(issuedCID, 40)})
	}
	runAt(t, in, 4_350, h3CloseEv(t, dcidA, 4_288, probeA))
	runAt(t, in, 5_400, udpBatch(quicClient, quicMirror, tail))
	runAt(t, in, 400_000)
	got := wantProbes(t, db, []int{5, 0}, probeA, "")
	if got[0].requests != 3 {
		t.Fatalf("requests %+v", got)
	}
	if r := recordOf(t, in, got[0].id); r.Close.How != "quic_close" || r.Close.By != "client" {
		t.Fatalf("first connection must get its client close: %+v", r.Close)
	}
	if cli, _ := segmentsOf(t, in, got[0].id); cli != 7+len(tail) {
		t.Fatalf("first connection has %d client segments, want %d", cli, 7+len(tail))
	}
	if cli, srv := segmentsOf(t, in, got[1].id); cli != 1 || srv != 1 {
		t.Fatalf("new connection has %d/%d segments, want only its Initial and the reply", cli, srv)
	}
}
