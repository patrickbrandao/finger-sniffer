package store

import (
	"container/list"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/patrickbrandao/finger-sniffer/pkg/fingerprint/p0f"
	"github.com/patrickbrandao/finger-sniffer/pkg/quicparse"
)

// lateLinger é quanto, depois do último pacote, uma conexão TCP ou QUIC fechada continua recebendo pacotes tardios (ACK
// final, RST depois do FIN), anexados ao pcap e ao registro já gravados em vez de virarem conexão nova ou pacote
// avulso; lateKeep é a folga extra na memória para o atraso do ingest (a aceitação usa o instante de captura).
const (
	lateLinger = 2 * time.Second
	lateKeep   = 10 * time.Second
)

// Teto da tabela de fluxos (ADR 0034 item 1, spec 004 RF-11a): no máximo maxFlows entradas; TCP que não completou
// o handshake sai por ociosidade em halfOpenIdle, não na ociosidade do TCP estabelecido.
const (
	maxFlows       = 8192
	maxAnsweredUDP = 2048 // UDP não-QUIC respondido na tabela (ADR 0069 item 2)
	halfOpenIdle   = 10 * time.Second
)

// Motivos de fs_store_flows_dropped_total.
const (
	dropEvicted   = "evicted"
	dropTableFull = "table_full"
)

// DefaultCloseGrace é a folga depois do FIN dos dois lados quando o ACK final não aparece (FS_TCP_CLOSE_GRACE).
const DefaultCloseGrace = 100 * time.Millisecond

// flowKey identifica um fluxo independente do sentido (pontas em ordem canônica).
type flowKey struct {
	l4   uint8
	a, b netip.AddrPort
}

func keyOf(l4 uint8, x, y netip.AddrPort) flowKey {
	if x.Compare(y) > 0 {
		x, y = y, x
	}
	return flowKey{l4: l4, a: x, b: y}
}

// conn é o estado em memória de uma conexão aberta (spec 004 RF-02, spec 013 RF-01..RF-03 básicos).
type conn struct {
	id       string
	l4       uint8
	family   int
	client   netip.AddrPort // quem mandou o primeiro pacote (SYN, no TCP)
	server   netip.AddrPort
	started  int64
	lastSeen int64
	degraded bool
	limited  bool // conta nos limites do modo degradado: TCP e QUIC (overloaded)
	refunded bool // a ficha das novas/s já foi devolvida (tentativa que não virou conexão)

	syn, synAck, established, firstData        int64
	clientFin, serverFin, clientRst, serverRst int64
	recentData                                 [closeRing]dataSeg // últimos dados antes do 1º FIN/RST
	recentN                                    int
	dataAfterFin                               bool
	inSegs, outSegs, inData, outData           int
	inBytes, outBytes                          int64
	pcapBytes                                  int64 // frames inteiros no pcap, até PcapMax
	pcapHdrBytes                               int64 // registros "só cabeçalhos" depois de PcapMax (orçamento próprio)
	truncated                                  bool  // lido pela API (live, sob t.mu): só muda por flowTable.mark (task 158)
	offloadSuspect                             bool  // algum pacote veio com FlagOffloadSuspect (spec 003 RF-06); idem
	closeAt                                    int64
	finEnd                                     [2]uint32 // seq depois do FIN (cliente, espelho)
	finAcked                                   [2]bool   // o outro lado já confirmou o FIN
	lingerUntil                                int64     // depois de finalizada: até quando aceita pacotes tardios
	serverSeen                                 bool
	clientReplied                              bool     // UDP: datagrama do cliente depois da 1ª resposta do espelho
	quicDCID                                   string   // DCID do primeiro Initial QUIC do cliente (hex)
	quicSCIDs                                  []string // SCIDs do espelho nos cabeçalhos longos (hex), até maxQUICCIDs
	ana                                        *analysis
	app                                        *appState // eventos de aplicação associados (spec 004)
	// quicShort são os DCID (bytes crus) dos cabeçalhos curtos do cliente, até maxQUICCIDs: CIDs que o espelho
	// emitiu em NEW_CONNECTION_ID e que só aparecem assim (task 435).
	quicShort []string
	// Usados só pelo laço de ingest (ADR 0034): unstored = a linha em connections foi desfeita com o rollback
	// do lote que a criou (a reentrega cria outra conn); finalTries = finalizações que falharam.
	unstored   bool
	finalTries int
	// botOpened: o opened de fs.v1.store.connection já saiu (ou sai no commit do lote em curso) — ADR 0076 item 1.
	// De mão única; o rollback do lote que o ligou o desfaz (Ingestor.botOpenUndo).
	botOpened bool
	// Estado da tabela de fluxos (com a trava): halfEl = posição na fila de não estabelecidas (despejo);
	// countedLive = conta em liveLim (TCP/QUIC vivas do modo degradado).
	halfEl      *list.Element
	ansEl       *list.Element // posição na fila de UDP não-QUIC respondido (ADR 0069 item 2)
	countedLive bool
	// suspect: o fluxo estava aberto quando um salto de sequência do stream revelou mensagens perdidas e não viu
	// pacote desde então; vence na ociosidade do meio-aberto (ADR 0041 item 4). Um pacote novo tira a marca.
	suspect bool
	// buf são os pacotes ainda não gravados em packets (task 248, pktbuf.go).
	buf pktBuf
}

// dataSeg é um segmento com dados, guardado para medir a ociosidade antes do fechamento.
type dataSeg struct {
	ts  int64
	cli bool
	n   int
}

// fromClient informa se o pacote foi enviado pelo cliente da conexão.
func (c *conn) fromClient(fi frameInfo) bool { return fi.srcAP() == c.client }

// observe atualiza o estado com um pacote.
func (c *conn) observe(fi frameInfo, ts int64, grace time.Duration) {
	c.lastSeen = ts
	c.suspect = false
	cli := c.fromClient(fi)
	if cli {
		c.inSegs++
		if c.serverSeen {
			c.clientReplied = true
		}
	} else {
		c.outSegs++
		c.serverSeen = true
	}
	if fi.payload > 0 {
		// só os dados até o primeiro FIN/RST contam para a ociosidade antes do fechamento (spec 013 RF-02):
		// o que vem depois (close_notify/GOAWAY do outro lado, "half-close test" do raw) já é o fechamento
		if c.clientFin == 0 && c.serverFin == 0 && c.clientRst == 0 && c.serverRst == 0 {
			c.recentData[c.recentN%closeRing] = dataSeg{ts: ts, cli: cli, n: fi.payload}
			c.recentN++
		}
		if cli {
			c.inData++
			c.inBytes += int64(fi.payload)
			if c.firstData == 0 {
				c.firstData = ts
			}
		} else {
			c.outData++
			c.outBytes += int64(fi.payload)
		}
		// Meio-fechamento: um lado fechou e o outro continua mandando dados.
		if (cli && c.serverFin != 0) || (!cli && c.clientFin != 0) {
			c.dataAfterFin = true
		}
	}
	if c.l4 != protoTCP {
		return
	}
	fl := fi.tcpFlags
	switch {
	case fl&tcpSYN != 0 && fl&tcpACK == 0 && cli && c.syn == 0:
		c.syn = ts
	case fl&tcpSYN != 0 && fl&tcpACK != 0 && !cli && c.synAck == 0:
		c.synAck = ts
	case fl&tcpACK != 0 && fl&tcpSYN == 0 && cli && c.synAck != 0 && c.established == 0:
		c.established = ts
	}
	var seq, ack uint32
	if len(fi.l4) >= 12 {
		seq, ack = binary.BigEndian.Uint32(fi.l4[4:8]), binary.BigEndian.Uint32(fi.l4[8:12])
	}
	if fl&tcpFIN != 0 {
		if cli && c.clientFin == 0 {
			c.clientFin = ts
			c.finEnd[0] = seq + uint32(fi.payload) + 1 //nolint:gosec // payload < 64 KiB
		} else if !cli && c.serverFin == 0 {
			c.serverFin = ts
			c.finEnd[1] = seq + uint32(fi.payload) + 1 //nolint:gosec // idem
		}
	}
	// ACK do FIN do outro lado (o FIN do segundo lado costuma confirmar o do primeiro)
	if fl&tcpACK != 0 {
		other, fin := 1, c.serverFin
		if !cli {
			other, fin = 0, c.clientFin
		}
		if fin != 0 && seqGE(ack, c.finEnd[other]) {
			c.finAcked[other] = true
		}
	}
	if fl&tcpRST != 0 {
		if cli && c.clientRst == 0 {
			c.clientRst = ts
		} else if !cli && c.serverRst == 0 {
			c.serverRst = ts
		}
	}
	// Fechamento (spec 004 RNF-01: registro em ≤ 500 ms): RST fecha na hora; FIN dos dois lados fecha assim que
	// os dois FIN estiverem confirmados (o ACK final) ou, sem ele, depois da folga. Pacotes que chegarem depois
	// (ACK repetido, RST depois do FIN) vão para o registro já gravado (flowTable.closed).
	switch {
	case c.clientRst != 0 || c.serverRst != 0:
		if c.closeAt == 0 || c.closeAt > ts {
			c.closeAt = ts
		}
	case c.clientFin != 0 && c.serverFin != 0:
		if c.finAcked[0] && c.finAcked[1] {
			if c.closeAt == 0 || c.closeAt > ts {
				c.closeAt = ts
			}
		} else if c.closeAt == 0 {
			c.closeAt = ts + grace.Nanoseconds()
		}
	}
}

// endTs é o fim da conexão: o último pacote ou, no QUIC encerrado pelo web, o evento de close se vier depois.
func (c *conn) endTs() int64 {
	if c.app != nil && c.app.h3CloseTs > c.lastSeen {
		return c.app.h3CloseTs
	}
	return c.lastSeen
}

// maxQUICCIDs limita os SCIDs do espelho guardados por conexão (Retry e Handshake costumam repetir o mesmo).
const maxQUICCIDs = 4

// knownQUICCID informa se o CID (hex) já pertence à conexão: o DCID original do cliente ou um SCID do espelho.
func (c *conn) knownQUICCID(cid string) bool {
	if cid == c.quicDCID {
		return true
	}
	for _, s := range c.quicSCIDs {
		if s == cid {
			return true
		}
	}
	return false
}

// newQUICInitial decide se um Initial do cliente (DCID dcid, capturado em ts) abre outra conexão na 5-tupla
// (ADR 0019, task 125): só quando foi capturado depois do fim visto pelo web e o DCID não é nenhum CID da
// conexão. O 2º Initial do cliente usa como DCID o SCID escolhido pelo espelho; se o evento de fim do web for
// aplicado antes do lote de pacotes que o contém, ele não pode dividir a conexão.
func (c *conn) newQUICInitial(dcid string, ts int64) bool {
	if c.app != nil && c.app.h3Close != nil && ts <= c.app.h3CloseTs {
		return false
	}
	return !c.knownQUICCID(dcid)
}

// noteQUICCIDs guarda o SCID dos cabeçalhos longos enviados pelo espelho e o DCID dos cabeçalhos curtos do
// cliente.
func (c *conn) noteQUICCIDs(fi frameInfo) {
	if c.fromClient(fi) {
		if len(c.quicShort) < maxQUICCIDs {
			if d, ok := c.quicShortDCID(fi.l4); ok && !slices.Contains(c.quicShort, string(d)) {
				c.quicShort = append(c.quicShort, string(d))
			}
		}
		return
	}
	if len(c.quicSCIDs) >= maxQUICCIDs {
		return
	}
	scid, ok := quicLongSCID(fi.l4)
	if !ok || scid == "" || c.knownQUICCID(scid) {
		return
	}
	c.quicSCIDs = append(c.quicSCIDs, scid)
}

// quicShortDCID devolve o DCID de um pacote de cabeçalho curto (udp é o cabeçalho UDP com os dados). O tamanho
// não vem no cabeçalho: é o dos CIDs do espelho, o do SCID dos cabeçalhos longos dele; sem SCID visto, não há.
func (c *conn) quicShortDCID(udp []byte) ([]byte, bool) {
	if len(c.quicSCIDs) == 0 || len(udp) < 9 {
		return nil, false
	}
	p := udp[8:]
	n := len(c.quicSCIDs[0]) / 2
	if p[0]&0xc0 != 0x40 || n == 0 || len(p) < 1+n {
		return nil, false
	}
	return p[1 : 1+n], true
}

// ownsQUIC informa se o pacote do cliente traz um CID desta conexão (task 435): cabeçalho longo com o DCID original
// ou um SCID do espelho, ou cabeçalho curto com um DCID que o cliente já usou nela ou um SCID do espelho. É a
// identidade que sobra depois de uma pausa do cliente, quando a 5-tupla sozinha não separa as conexões.
func (c *conn) ownsQUIC(fi frameInfo) bool {
	if c.l4 != protoUDP || len(fi.l4) < 9 || !c.fromClient(fi) {
		return false
	}
	if fi.l4[8]&0x80 != 0 {
		d, ok := quicLongDCID(fi.l4)
		return ok && d != "" && c.knownQUICCID(d)
	}
	d, ok := c.quicShortDCID(fi.l4)
	if !ok {
		return false
	}
	for _, s := range c.quicShort {
		if s == string(d) {
			return true
		}
	}
	return slices.Contains(c.quicSCIDs, hex.EncodeToString(d))
}

// isQUICFlow informa se o fluxo UDP é QUIC: evento h3 ou cabeçalho longo do espelho visto.
func (c *conn) isQUICFlow() bool {
	return c.l4 == protoUDP && (c.app.isQUIC() || len(c.quicSCIDs) > 0)
}

// quicCIDsKnown informa se o fluxo já viu os CIDs de que um Initial do cliente da mesma conexão poderia vir (task
// 424): o espelho já mandou cabeçalho longo (SCID dele, inclusive o do Retry), ou nunca respondeu (o fluxo não
// tem handshake a continuar). Não basta para dividir: o cliente ainda pode usar no Initial um CID emitido em
// NEW_CONNECTION_ID, que o store não vê (quicFirstInitial, task 427).
func (c *conn) quicCIDsKnown() bool { return len(c.quicSCIDs) > 0 || !c.serverSeen }

// closing informa se a conexão já viu o fechamento (FIN dos dois lados ou RST).
func (c *conn) closing() bool { return c.closeAt != 0 }

// evictable informa se a entrada pode ser despejada com a tabela cheia (ADR 0034 item 1, ADR 0069): TCP sem o
// ACK do cliente depois do SYN-ACK, ou UDP sem resposta do espelho (inclusive o que parece Initial QUIC: o
// formato do datagrama do cliente não basta). A transição é de mão única.
func (c *conn) evictable() bool {
	if c.l4 == protoTCP {
		return c.established == 0
	}
	return !c.limited && !c.serverSeen
}

// answeredUDP informa se a entrada é UDP não-QUIC respondido (DNS e afins): teto próprio e segunda fila de
// despejo (ADR 0069 item 2). Deixa de valer se o fluxo virar QUIC (evento h3).
func (c *conn) answeredUDP() bool { return c.l4 == protoUDP && c.serverSeen && !c.limited }

// isStray decide o que vira pacote avulso em vez de conexão (spec 004 RF-03): TCP que nunca completou o
// handshake (SYN sem resposta, SYN recusado com RST, varreduras) e UDP sem nenhuma resposta.
func (c *conn) isStray() bool {
	if c.l4 == protoTCP {
		return c.synAck == 0
	}
	return !c.serverSeen
}

// botReady informa se a conexão já está estabelecida para o canal do bot (ADR 0076 item 1): TCP com o ACK do
// cliente depois do SYN-ACK, UDP com datagrama do cliente depois da resposta do espelho, ou qualquer evento de
// aplicação incorporado.
func (c *conn) botReady() bool {
	if c.app != nil && c.app.events > 0 {
		return true
	}
	if c.l4 == protoTCP {
		return c.established != 0
	}
	return c.clientReplied
}

// flowTable guarda as conexões abertas. É usada pelo ingest e consultada pela API (registro ao vivo).
type flowTable struct {
	mu     sync.Mutex
	conns  map[flowKey]*conn
	closed map[flowKey]*conn // TCP e QUIC já finalizadas, à espera de pacotes tardios até lingerUntil
	byID   map[string]*conn
	// finalizing são as conexões que saíram da tabela e esperam a finalização no ingest (ADR 0034): a linha
	// delas ainda tem ended_ns nulo, mas não é órfã (Retention.Tracked).
	finalizing map[string]*conn
	// hidden são as conexões abertas de um probe apagado pelo DELETE (ADR 0034 item 8): a linha já saiu do banco
	// e o ingest descarta os pacotes e eventos delas até a conexão fechar.
	hidden   map[string]struct{}
	reserved map[flowKey]reservation // conn_id reservados por fs.v1.store.conn_id (ADR 0017)
	// late são os conn_id das conexões só de eventos guardados para os pacotes atrasados delas (reserveFor). Ficam
	// fora de reserved: o accept de uma conexão nova na mesma 5-tupla ganha uma reserva própria (task 424).
	late map[flowKey]reservation
	// claimed são as reservas consumidas por conexões só de eventos no lote em curso, repostas no rollback.
	claimed []claimedReservation
	// maxReserved é o teto de reservas pedidas por fs.v1.store.conn_id (0: maxReservations; testes trocam) e
	// reservedSwept o instante da última varredura das vencidas feita pelo teto (task 421).
	maxReserved   int
	reservedSwept int64
	newID         func(ts int64) string
	grace         time.Duration
	tcpIdle       time.Duration // TCP estabelecido
	quicIdle      time.Duration // UDP com evento h3 e sem close
	udpIdle       time.Duration
	maxFlows      int        // teto de entradas (maxFlows; testes trocam)
	half          *list.List // entradas despejáveis (evictable), da mais antiga para a mais nova
	// answered são os fluxos UDP não-QUIC respondidos (answeredUDP), do mais antigo para o mais novo, até
	// maxAnswered (ADR 0069 item 2).
	answered    *list.List
	maxAnswered int
	liveLim     int // TCP e QUIC vivas na tabela (ver overloaded), mantido incrementalmente
	maxOpen     int
	maxNewPerS  int
	newTokens   float64 // balde das novas/s (overloaded)
	tokensAt    int64   // instante (captura) da última recarga; 0 = balde cheio
	fullSince   int64   // instante (captura) em que as vivas chegaram a maxOpen; 0 = abaixo do limite
	segTracked  int
	// space é o estado do espaço do banco: no modo banco cheio toda conexão nova sai degradada (ADR 0045 item 5).
	space   *dbSpace
	p0f     *p0f.DB
	clocks  clockRegistry
	cookies cookieHistory
}

func newFlowTable(cfg IngestConfig) *flowTable {
	seg := cfg.SegmentsTracked
	if seg <= 0 {
		seg = 32
	}
	db := cfg.P0F
	if db == nil {
		db = &p0f.DB{} // sem banco: assinatura crua sem palpite de SO
	}
	quicIdle := cfg.QUICIdle
	if quicIdle == 0 {
		quicIdle = cfg.TCPIdle
	}
	return &flowTable{
		quicIdle: quicIdle, maxFlows: maxFlows, half: list.New(), answered: list.New(), maxAnswered: maxAnsweredUDP,
		conns: map[flowKey]*conn{}, closed: map[flowKey]*conn{}, byID: map[string]*conn{}, finalizing: map[string]*conn{}, hidden: map[string]struct{}{},
		reserved: map[flowKey]reservation{}, late: map[flowKey]reservation{}, grace: cfg.CloseGrace, tcpIdle: cfg.TCPIdle,
		udpIdle: cfg.UDPIdle, maxOpen: cfg.MaxOpen, maxNewPerS: cfg.MaxNewPerS, newID: newULID,
		segTracked: seg, p0f: db,
	}
}

// finish fecha a análise de uma conexão que saiu da tabela: grupo de relógio e SYN cookie.
func (t *flowTable) finish(c *conn) {
	if c.ana.cookieJudged {
		return
	}
	c.ana.cookieJudged = true
	// Tentativa que vira avulso (SYN sem resposta, varredura) não registra grupo: o registro não tem tcp, e um
	// flood de SYNs retransmitidos encheria o registro de relógios (task 141).
	if !c.isStray() || c.app.events > 0 {
		c.ana.clockGroup = t.clocks.assign(c, true)
	}
	if c.synAck != 0 {
		c.ana.cookie = c.ana.synCookie(t.cookies.rose(c.synAck))
	}
}

// sampleCookies registra uma leitura do contador TcpExt SyncookiesSent.
func (t *flowTable) sampleCookies(ts, v int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cookies.add(ts, v)
}

// newULID gera o conn_id com o instante do primeiro pacote.
func newULID(ts int64) string {
	return ulid.MustNew(ulid.Timestamp(time.Unix(0, ts)), ulid.DefaultEntropy()).String()
}

// mark liga truncated e/ou offloadSuspect da conexão sob a trava: a API lê os dois em live (task 158). Só o laço
// de ingest escreve nesses campos, então ele pode lê-los sem trava para evitar a trava quando já estão ligados.
func (t *flowTable) mark(c *conn, truncated, offloadSuspect bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c.truncated = c.truncated || truncated
	c.offloadSuspect = c.offloadSuspect || offloadSuspect
}

// live devolve o registro atual de uma conexão ainda aberta.
func (t *flowTable) live(id string) (connectionJSON, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c, ok := t.byID[id]
	if !ok {
		return connectionJSON{}, false
	}
	r := c.record(0, "")
	if r.TCP != nil {
		// provisório: sem registrar grupo novo enquanto a conexão está aberta
		r.TCP.TSClockGroup = t.clocks.assign(c, false)
		if c.synAck != 0 {
			r.TCP.SynCookieServer = c.ana.synCookie(t.cookies.rose(c.synAck))
		}
	}
	return r, true
}

// result descreve o que o ingest deve fazer com um pacote.
type result struct {
	stray   bool  // gravar como pacote avulso, sem conexão
	conn    *conn // conexão do pacote
	created bool  // conexão nova (inserir a linha)
	ended   *conn // conexão anterior com a mesma 5-tupla que terminou agora (reuso)
	late    bool  // pacote tardio de uma conexão já gravada (conn é ela)
	hidden  bool  // conexão de um probe apagado: descartar (ADR 0034 item 8)
	evicted *conn // entrada despejada pela tabela cheia: apagar a linha dela, sem registro nem avulso
	dropped bool  // 5-tupla nova recusada pela tabela cheia: nada a gravar
}

// add põe a conexão na tabela (com a trava).
func (t *flowTable) add(k flowKey, c *conn) {
	t.conns[k] = c
	t.byID[c.id] = c
	if c.evictable() {
		c.halfEl = t.half.PushBack(k)
	}
	t.syncAnswered(k, c)
	t.syncLive(c, true)
}

// drop tira a conexão da tabela (com a trava).
func (t *flowTable) drop(k flowKey, c *conn) {
	delete(t.conns, k)
	delete(t.byID, c.id)
	if c.halfEl != nil {
		t.half.Remove(c.halfEl)
		c.halfEl = nil
	}
	if c.ansEl != nil {
		t.answered.Remove(c.ansEl)
		c.ansEl = nil
	}
	t.syncLive(c, false)
}

// refresh atualiza as filas de despejo e a contagem de vivas depois de um pacote ou evento (com a trava).
func (t *flowTable) refresh(c *conn) {
	if c.halfEl != nil && !c.evictable() {
		t.half.Remove(c.halfEl)
		c.halfEl = nil
	}
	t.syncAnswered(keyOf(c.l4, c.client, c.server), c)
	t.syncLive(c, true)
}

// syncAnswered põe ou tira a entrada da fila de UDP não-QUIC respondido (com a trava).
func (t *flowTable) syncAnswered(k flowKey, c *conn) {
	switch want := c.answeredUDP(); {
	case want && c.ansEl == nil:
		c.ansEl = t.answered.PushBack(k)
	case !want && c.ansEl != nil:
		t.answered.Remove(c.ansEl)
		c.ansEl = nil
	}
}

// evictAnswered despeja o UDP não-QUIC respondido mais antigo, exceto keep (nil se não há).
func (t *flowTable) evictAnswered(keep *conn) *conn {
	e := t.answered.Front()
	if e == nil {
		return nil
	}
	k, _ := e.Value.(flowKey)
	c := t.conns[k]
	if c == nil {
		t.answered.Remove(e) // não acontece: drop tira da fila
		return nil
	}
	if c == keep {
		return nil
	}
	t.drop(k, c)
	return c
}

// establishQUIC marca o fluxo UDP como QUIC estabelecido (resposta do espelho com cabeçalho longo ou evento h3,
// ADR 0069 item 1): só então conta nas simultâneas e gasta a ficha das novas/s. O degradado continua o decidido
// na criação (com o limite já passado, a conexão nova sai degradada como antes).
func (t *flowTable) establishQUIC(c *conn, ts int64) {
	if c.l4 != protoUDP || c.limited {
		return
	}
	c.limited = true
	if !t.space.isFull() {
		t.refill(ts)
		if t.newTokens >= 1 {
			t.newTokens--
		}
	}
}

// syncLive mantém liveLim: conta a conexão TCP/QUIC que está na tabela e ainda não fechou.
func (t *flowTable) syncLive(c *conn, inTable bool) {
	want := inTable && c.limited && !c.closing()
	if want == c.countedLive {
		return
	}
	c.countedLive = want
	if want {
		t.liveLim++
	} else {
		t.liveLim--
	}
}

// evictOldest despeja a entrada não estabelecida mais antiga e a devolve; sem nenhuma, o UDP não-QUIC
// respondido mais antigo (ADR 0069 item 2); nil se não há nenhum dos dois. A ficha das novas/s volta, como na
// tentativa que vira avulso.
func (t *flowTable) evictOldest() *conn {
	e := t.half.Front()
	if e == nil {
		return t.evictAnswered(nil)
	}
	k, _ := e.Value.(flowKey)
	c := t.conns[k]
	if c == nil {
		t.half.Remove(e) // não acontece: drop tira da fila
		return nil
	}
	t.drop(k, c)
	t.refund(c)
	return c
}

// handle correlaciona um pacote (spec 004 RF-02/RF-03).
func (t *flowTable) handle(fi frameInfo, ts int64) result {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !fi.ok || !fi.ports || (fi.proto != protoTCP && fi.proto != protoUDP) {
		return result{stray: true}
	}
	k := keyOf(fi.proto, fi.srcAP(), fi.dstAP())
	c := t.conns[k]
	var res result

	isSYN := fi.proto == protoTCP && fi.tcpFlags&tcpSYN != 0 && fi.tcpFlags&tcpACK == 0
	// Um SYN novo sobre uma conexão que já fechou abre outra conexão (reuso da 5-tupla).
	// No QUIC, um Initial do cliente com DCID novo depois do close da conexão anterior abre outra (ADR 0019); sem o
	// close (CONNECTION_CLOSE perdido: o web só fecha na ociosidade), também, quando o DCID não pode ser da mesma
	// conexão (quicCIDsKnown, task 424) e o Initial é o primeiro de uma conexão (quicFirstInitial, task 427): o
	// cliente pode passar ainda no Initial a um CID que o espelho emitiu em NEW_CONNECTION_ID, fora da vista do
	// store, mas esse Initial continua cifrado com as chaves do DCID original.
	newQUIC := false
	dcid, isInitial := "", false
	if fi.proto == protoUDP {
		dcid, isInitial = quicInitialDCID(fi.l4)
		newQUIC = c != nil && isInitial && c.fromClient(fi) && c.newQUICInitial(dcid, ts) &&
			(c.closing() || (c.quicCIDsKnown() && quicFirstInitial(fi.l4)))
	}
	// Pacote do cliente com um CID da conexão QUIC anterior da 5-tupla, já gravada, e não da aberta: é da anterior
	// (task 435). Depois de uma pausa do cliente, o resto da conexão chega com a seguinte já aberta na porta.
	if c != nil && !newQUIC && fi.proto == protoUDP && c.fromClient(fi) && !c.ownsQUIC(fi) {
		if old := t.closed[k]; old != nil && old != c && t.quicLate(old, fi, ts) {
			return t.lateQUIC(old, fi, ts)
		}
	}
	if c != nil && (newQUIC || (isSYN && (c.closing() || (c.established != 0 && c.fromClient(fi))))) {
		t.drop(k, c)
		t.finalizing[c.id] = c
		t.finish(c)
		if newQUIC && c.isQUICFlow() && !c.isStray() {
			// Fica para os pacotes com os CIDs dela (quicLate), sem a folga livre dos tardios: o próximo pacote sem
			// CID dela é da conexão nova.
			c.lingerUntil = c.endTs()
			t.closed[k] = c
		}
		res.ended, c = c, nil
	}
	if c == nil {
		if old := t.closed[k]; old != nil {
			// SYN, ou Initial do cliente com DCID novo, é conexão nova; o resto é tardio da gravada (na folga, ou
			// com um CID dela até a ociosidade QUIC, task 435)
			fresh := isSYN || (isInitial && old.fromClient(fi) && old.newQUICInitial(dcid, ts))
			switch {
			case !fresh && ts <= old.lingerUntil:
				if fi.proto == protoUDP && old.ownsQUIC(fi) {
					// pacote do cliente com um CID dela: a conexão continua, e as respostas do espelho também
					old.lingerUntil = max(old.lingerUntil, ts+lateLinger.Nanoseconds())
				}
				old.observe(fi, ts, t.grace)
				if fi.proto == protoUDP {
					old.noteQUICCIDs(fi)
				}
				old.analyze(fi, ts, old.fromClient(fi), t)
				return result{conn: old, late: true}
			case !fresh && t.quicLate(old, fi, ts):
				return t.lateQUIC(old, fi, ts)
			case old.isQUICFlow() && old != res.ended:
				// Conexão QUIC nova na porta: a gravada fica só para os pacotes com os CIDs dela.
				old.lingerUntil = min(old.lingerUntil, ts)
			case old != res.ended:
				delete(t.closed, k)
			}
		}
	}
	if c == nil {
		// RST sem conexão conhecida é avulso.
		if fi.proto == protoTCP && fi.tcpFlags&tcpRST != 0 {
			return result{stray: true, ended: res.ended}
		}
		// Tabela cheia: despeja a não estabelecida mais antiga ou, sem nenhuma, recusa a 5-tupla nova.
		if len(t.conns) >= t.maxFlows {
			if res.evicted = t.evictOldest(); res.evicted == nil {
				return result{dropped: true, ended: res.ended}
			}
		}
		c = &conn{
			id: t.takeFor(k, ts),
			l4: fi.proto, family: fi.family, client: fi.srcAP(), server: fi.dstAP(), started: ts,
			ana: newAnalysis(), app: newAppState(),
		}
		// UDP (inclusive o que parece Initial QUIC) só é limited depois da resposta do espelho (ADR 0069).
		c.limited = fi.proto == protoTCP
		c.degraded = t.overloaded(ts, c.limited)
		t.add(k, c)
		res.created = true
	}
	if isInitial && c.quicDCID == "" && c.fromClient(fi) {
		c.quicDCID = dcid
	}
	if fi.proto == protoUDP {
		c.noteQUICCIDs(fi)
		if len(c.quicSCIDs) > 0 {
			t.establishQUIC(c, ts)
		}
	}
	c.observe(fi, ts, t.grace)
	c.analyze(fi, ts, c.fromClient(fi), t)
	t.refresh(c)
	// Teto do UDP não-QUIC respondido: o que acabou de entrar despeja o mais antigo do tipo (ADR 0069 item 2).
	if res.evicted == nil && t.answered.Len() > t.maxAnswered {
		res.evicted = t.evictAnswered(c)
	}
	// SYN recusado (RST do espelho sem SYN-ACK, porta fechada ou varredura): não é conexão, devolve a ficha.
	if c.l4 == protoTCP && c.synAck == 0 && c.serverRst != 0 {
		t.refund(c)
	}
	res.conn = c
	if len(t.hidden) > 0 {
		_, res.hidden = t.hidden[c.id]
	}
	return res
}

// quicLate informa se o pacote do cliente é tardio da conexão QUIC gravada old pela identidade (task 435): um CID
// dela (ownsQUIC), até a ociosidade QUIC da tabela depois do fim dela, e com a finalização já feita (o pcap gravado
// recebe os tardios). Chamado com a trava.
func (t *flowTable) quicLate(old *conn, fi frameInfo, ts int64) bool {
	if _, fin := t.finalizing[old.id]; fin || ts < old.started || ts > old.endTs()+t.quicIdle.Nanoseconds() {
		return false
	}
	return old.ownsQUIC(fi)
}

// lateQUIC anexa o pacote à conexão QUIC gravada old (tardio) e abre a folga dos tardios a partir dele: as
// respostas do espelho vêm logo depois e não trazem CID que as separe. Chamado com a trava.
func (t *flowTable) lateQUIC(old *conn, fi frameInfo, ts int64) result {
	old.lingerUntil = max(old.lingerUntil, ts+lateLinger.Nanoseconds())
	old.observe(fi, ts, t.grace)
	old.noteQUICCIDs(fi)
	old.analyze(fi, ts, true, t)
	return result{conn: old, late: true}
}

// refund devolve a ficha das novas/s de uma tentativa que virou pacote avulso (spec 004 RF-03), para que
// varreduras e SYNs sem resposta não esvaziem o balde da carga legítima (task 103).
func (t *flowTable) refund(c *conn) {
	if !c.limited || c.refunded {
		return
	}
	c.refunded = true
	t.newTokens = min(float64(t.maxNewPerS), t.newTokens+1)
}

// overloaded aplica o modo degradado (spec 004 RF-11): acima de maxOpen conexões simultâneas ou de maxNewPerS
// novas/s (task 103). Decisões:
//   - Contam só conexões TCP e QUIC (limited) ainda vivas: as que já fecharam (FIN dos dois lados ou RST) e só
//     esperam a folga de fechamento saem da conta, e fluxos UDP que não são QUIC (consultas DNS, que ficam 30 s
//     na tabela por ociosidade) não ocupam vaga. Eles ainda saem degradados quando o limite já foi passado.
//   - As novas/s vêm de um balde de maxNewPerS fichas recarregado a maxNewPerS/s, no instante de captura: o
//     perfil exato (50/s em intervalos de 20 ms) com jitter de rede não degrada, uma rajada de até maxNewPerS
//     passa e uma taxa sustentada acima do limite esvazia o balde e degrada o excedente. A janela fixa de 1 s
//     de antes degradava no próprio perfil (a 51ª conexão com 5 ms de adiantamento já passava do limite).
//   - Tentativas que viram pacote avulso (SYN recusado ou sem resposta) devolvem a ficha (refund): no perfil
//     exato, ~0,7 varredura/s esvaziava o balde aos poucos e degradava as conexões da carga nos minutos finais.
//   - O limite de simultâneas só degrada quando o excesso dura mais de fullHold no tempo de captura (task 108):
//     depois de uma pausa da rede, os SYNs novos e os FINs das conexões que terminaram durante a pausa chegam
//     juntos, os SYNs na frente, e a conta passa de 200 por alguns milissegundos sem haver 200 conexões de fato.
//     O excesso dentro dessa janela continua limitado pelo balde das novas/s (no máximo ~maxNewPerS a mais).
//   - No modo banco cheio (ADR 0045 item 5) toda conexão nova sai degradada, sem gastar ficha.
func (t *flowTable) overloaded(ts int64, limited bool) bool {
	if t.space.isFull() {
		return true
	}
	t.refill(ts)
	full := t.full(ts)
	if !limited {
		return full || t.newTokens < 1
	}
	if t.newTokens < 1 {
		return true
	}
	t.newTokens--
	return full
}

// fullHold é quanto tempo (captura) as vivas precisam ficar em maxOpen ou acima antes de degradar.
const fullHold = 200 * time.Millisecond

// full diz se o limite de simultâneas vale para uma conexão nova em ts. As vivas só sobem quando uma conexão é
// criada, e toda criação passa por aqui; por isso a primeira criação que vê a conta abaixo do limite zera a janela.
func (t *flowTable) full(ts int64) bool {
	if t.maxOpen <= 0 {
		return true // limite zero: tudo degradado, sem janela
	}
	if t.liveLimited() < t.maxOpen {
		t.fullSince = 0
		return false
	}
	if t.fullSince == 0 {
		t.fullSince = max(ts, 1)
	}
	return ts-t.fullSince > fullHold.Nanoseconds()
}

// refill recarrega o balde das novas/s até o instante ts (pacotes fora de ordem não recarregam).
func (t *flowTable) refill(ts int64) {
	capacity := float64(t.maxNewPerS)
	switch {
	case t.tokensAt == 0:
		t.newTokens = capacity
	case ts > t.tokensAt:
		t.newTokens = min(capacity, t.newTokens+float64(ts-t.tokensAt)*capacity/float64(time.Second))
	default:
		return
	}
	t.tokensAt = ts
}

// liveLimited conta as conexões TCP e QUIC abertas que ainda não fecharam (ver overloaded), em O(1).
func (t *flowTable) liveLimited() int { return t.liveLim }

// due tira da tabela e devolve as conexões que terminaram (fechamento + folga, ou ociosidade).
func (t *flowTable) due(now int64) []*conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expireReservations(now)
	for k, r := range t.late {
		if now > r.expires {
			delete(t.late, k)
		}
	}
	var out []*conn
	for k, c := range t.conns {
		idle := t.tcpIdle
		switch {
		case c.l4 == protoTCP && c.established == 0:
			idle = halfOpenIdle // não completou o handshake (ADR 0034 item 1)
		case c.l4 == protoUDP && c.app.isQUIC():
			idle = t.quicIdle // UDP com evento h3 e sem close (QUIC não tem FIN, ADR 0019)
		case c.l4 == protoUDP:
			idle = t.udpIdle
		}
		if c.suspect {
			idle = min(idle, halfOpenIdle) // aberto antes de uma lacuna do stream (ADR 0041 item 4)
		}
		if (c.closing() && now >= c.closeAt) || now-c.lastSeen > idle.Nanoseconds() {
			out = append(out, c)
			t.drop(k, c)
			t.finalizing[c.id] = c
			t.finish(c)
			if c.isStray() {
				t.refund(c)
			}
			// só a que vira conexão gravada (a que vira pacotes avulsos sai do banco: o tardio é avulso também)
			if c.closing() && (c.l4 == protoTCP || c.app.isQUIC()) && (!c.isStray() || c.app.events > 0) {
				c.lingerUntil = c.endTs() + lateLinger.Nanoseconds()
				t.closed[k] = c
			}
		}
	}
	for k, c := range t.closed {
		// a aceitação compara o instante de captura; a remoção dá folga para o atraso do ingest
		if now > c.lingerUntil+lateKeep.Nanoseconds() {
			delete(t.closed, k)
		}
	}
	return out
}

// markSuspect marca os fluxos abertos cujo último pacote é anterior a before (instante de publicação da mensagem
// que revelou um salto de sequência do stream): o FIN/RST deles pode ter expirado no stream (ADR 0041 item 4).
func (t *flowTable) markSuspect(before int64) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for _, c := range t.conns {
		if c.lastSeen < before && !c.suspect {
			c.suspect = true
			n++
		}
	}
	return n
}

// quicInitialDCID devolve o DCID (hex) de um pacote Initial QUIC de cabeçalho longo; udp é o cabeçalho UDP com
// os dados. Versão 2 (RFC 9369) usa o tipo 1 para o Initial; v1 e versões desconhecidas, o tipo 0.
func quicInitialDCID(udp []byte) (string, bool) {
	if len(udp) < 8+7 {
		return "", false
	}
	p := udp[8:]
	if p[0]&0x80 == 0 {
		return "", false // cabeçalho curto
	}
	version := binary.BigEndian.Uint32(p[1:5])
	typ := (p[0] >> 4) & 0x03
	switch {
	case version == 0:
		return "", false // negociação de versão
	case version == 0x6b3343cf:
		if typ != 1 {
			return "", false
		}
	case typ != 0:
		return "", false
	}
	n := int(p[5])
	if n > 20 || len(p) < 6+n {
		return "", false
	}
	return hex.EncodeToString(p[6 : 6+n]), true
}

// quicFirstInitial informa se o primeiro pacote do datagrama (udp é o cabeçalho UDP com os dados) é um Initial do
// cliente que decifra com as chaves derivadas do próprio DCID (RFC 9001 seção 5.2). As chaves Initial de uma
// conexão vêm do DCID do primeiro Initial dela (ou do SCID do Retry, que o store já conhece), então só o Initial
// de uma conexão que começa passa; o da mesma conexão com outro DCID (SCID do espelho ou CID de NEW_CONNECTION_ID)
// não decifra. Versão sem chaves conhecidas não passa. Só roda no caso raro do Initial com DCID fora dos
// conhecidos num fluxo aberto (task 427).
func quicFirstInitial(udp []byte) bool {
	if len(udp) < 8 {
		return false
	}
	p := udp[8:]
	h, err := quicparse.ParseLongHeader(p)
	if err != nil || h.Type != quicparse.PacketInitial {
		return false
	}
	keys, err := quicparse.NewInitialKeys(h.Version, h.DCID, false)
	if err != nil {
		return false
	}
	_, err = keys.Open(p, h, -1)
	return err == nil
}

// quicLongDCID devolve o DCID (hex) de um pacote QUIC de cabeçalho longo de qualquer tipo, exceto a negociação de
// versão; udp é o cabeçalho UDP com os dados.
func quicLongDCID(udp []byte) (string, bool) {
	if len(udp) < 8+7 {
		return "", false
	}
	p := udp[8:]
	if p[0]&0x80 == 0 || binary.BigEndian.Uint32(p[1:5]) == 0 {
		return "", false
	}
	n := int(p[5])
	if n > 20 || len(p) < 6+n {
		return "", false
	}
	return hex.EncodeToString(p[6 : 6+n]), true
}

// quicLongSCID devolve o SCID (hex) de um pacote QUIC de cabeçalho longo (Initial, 0-RTT, Handshake ou Retry,
// qualquer versão exceto a negociação); udp é o cabeçalho UDP com os dados.
func quicLongSCID(udp []byte) (string, bool) {
	if len(udp) < 8+7 {
		return "", false
	}
	p := udp[8:]
	if p[0]&0x80 == 0 || binary.BigEndian.Uint32(p[1:5]) == 0 {
		return "", false
	}
	n := int(p[5])
	if n > 20 || len(p) < 6+n+1 {
		return "", false
	}
	off := 6 + n
	m := int(p[off])
	if m > 20 || len(p) < off+1+m {
		return "", false
	}
	return hex.EncodeToString(p[off+1 : off+1+m]), true
}

// undoCreated desfaz na tabela as conexões criadas por um lote cuja transação foi desfeita (ADR 0034): saem da
// tabela, devolvem a ficha das novas/s e deixam o conn_id reservado para a 5-tupla, para a reentrega recriá-las
// com o mesmo ID. As que já saíram da tabela no mesmo lote (reuso) ficam marcadas unstored: não há linha a
// finalizar.
func (t *flowTable) undoCreated(conns []*conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range conns {
		c.unstored = true
		k := keyOf(c.l4, c.client, c.server)
		if t.conns[k] != c {
			continue
		}
		t.drop(k, c)
		t.refund(c)
		t.reserved[k] = reservation{id: c.id, expires: c.started + eventOnlyIdle.Nanoseconds()}
	}
}

// connByID devolve a conexão aberta com o conn_id (nil se saiu da tabela).
func (t *flowTable) connByID(id string) *conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.byID[id]
}

// finalized tira as conexões do conjunto à espera da finalização (registro gravado ou desistência).
func (t *flowTable) finalized(conns ...*conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range conns {
		delete(t.finalizing, c.id)
		delete(t.hidden, c.id)
	}
}

// hide marca as conexões abertas (ou à espera da finalização) de um probe apagado; as que o ingest não conhece
// ficam de fora, porque nada as tiraria do conjunto.
func (t *flowTable) hide(ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		_, fin := t.finalizing[id]
		if _, open := t.byID[id]; open || fin {
			t.hidden[id] = struct{}{}
		}
	}
}

// unhide desfaz hide (transação do DELETE desfeita).
func (t *flowTable) unhide(ids []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range ids {
		delete(t.hidden, id)
	}
}

// isHidden informa se a conexão é de um probe apagado (ver hide).
func (t *flowTable) isHidden(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, ok := t.hidden[id]
	return ok
}

// tracked informa se o conn_id está na memória do ingest (aberto ou à espera da finalização): a retenção não
// apaga a linha dele mesmo com ended_ns nulo.
func (t *flowTable) tracked(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.byID[id]; ok {
		return true
	}
	_, ok := t.finalizing[id]
	return ok
}

// open devolve quantas conexões estão abertas.
func (t *flowTable) open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.conns)
}
