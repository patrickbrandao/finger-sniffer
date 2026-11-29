package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/patrickbrandao/finger-sniffer/pkg/event"
)

// reservationTTL é quanto vale um conn_id reservado sem conexão (ADR 0017).
const reservationTTL = 30 * time.Second

// maxReservations é o teto padrão de reservas pendentes pedidas por fs.v1.store.conn_id (task 421). A 100
// conexões novas/s e 30 s de validade, o uso legítimo fica perto de 3 000; 65 536 reservas são uns 10 MiB.
const maxReservations = 65536

// errReservationsFull recusa um pedido de conn_id com o mapa de reservas no teto: o pedido fica sem resposta e o
// produtor segue com conn_id: unknown, como num pedido inválido.
var errReservationsFull = errors.New("conn_id: reservations full")

// reservation é um conn_id prometido a uma 5-tupla antes de o store ver os pacotes dela.
type reservation struct {
	id      string
	expires int64 // ns, no mesmo relógio dos pacotes (tempo real do kernel)
}

// connID responde fs.v1.store.conn_id: o ID da conexão aberta com a 5-tupla ou um ULID reservado por 30 s.
// now é o instante de chegada da requisição; ts é o instante do accept informado pelo produtor.
// Com o mapa de reservas no teto (reservedFull), a reserva nova é recusada com errReservationsFull.
func (t *flowTable) connID(l4 uint8, client, server netip.AddrPort, ts, now int64) (id string, reserved bool, err error) {
	return t.connIDFor(l4, client, server, "", ts, now)
}

// connIDFor é o connID com o DCID (hex) do primeiro Initial QUIC do pedido, "" sem ele (task 434): a aberta da
// 5-tupla que não tem esse DCID entre os CIDs dela nem nos eventos dela é a anterior, ainda sem o fim visto, e a
// conexão do pedido ganha uma reserva própria. Sem DCID (TCP, ou o web não o tem), vale a aberta.
func (t *flowTable) connIDFor(l4 uint8, client, server netip.AddrPort, dcid string, ts, now int64) (id string, reserved bool, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := keyOf(l4, client, server)
	// Conexão já fechando é a anterior com a mesma 5-tupla: a nova (do accept) ainda vai começar.
	if c := t.conns[k]; c != nil && !c.closing() && !c.otherQUIC(dcid) {
		return c.id, false, nil
	}
	if r, ok := t.reserved[k]; ok && now <= r.expires {
		return r.id, true, nil
	}
	if _, ok := t.reserved[k]; !ok && t.reservedFull(now) {
		return "", false, errReservationsFull
	}
	if ts <= 0 {
		ts = now
	}
	r := reservation{id: t.newID(ts), expires: now + reservationTTL.Nanoseconds()}
	t.reserved[k] = r
	return r.id, true, nil
}

// otherQUIC informa se o DCID (hex) de um pedido de conn_id é de outra conexão QUIC que não esta: a conexão tem
// DCID conhecido e o do pedido não é CID dela nem o dcid_hex dos eventos dela. Chamado com a trava.
func (c *conn) otherQUIC(dcid string) bool {
	if dcid == "" || c.l4 != protoUDP || c.quicDCID == "" || c.knownQUICCID(dcid) {
		return false
	}
	return c.app == nil || c.app.h3DCID() != dcid
}

// reservedFull diz se o mapa de reservas chegou ao teto. No teto, varre as vencidas antes de recusar, no máximo
// uma vez por segundo (a varredura percorre o mapa inteiro). Chamado com a trava.
func (t *flowTable) reservedFull(now int64) bool {
	limit := t.maxReserved
	if limit <= 0 {
		limit = maxReservations
	}
	if len(t.reserved) < limit {
		return false
	}
	if now-t.reservedSwept >= time.Second.Nanoseconds() {
		t.reservedSwept = now
		t.expireReservations(now)
	}
	return len(t.reserved) >= limit
}

// takeReserved devolve o ID reservado para a 5-tupla (e consome a reserva) ou gera um novo. Chamado com a trava.
func (t *flowTable) takeReserved(k flowKey, ts int64) string {
	if r, ok := t.reserved[k]; ok {
		delete(t.reserved, k)
		if ts <= r.expires {
			return r.id
		}
	}
	return t.newID(ts)
}

// expireReservations apaga as reservas vencidas. Chamado com a trava.
func (t *flowTable) expireReservations(now int64) {
	for k, r := range t.reserved {
		if now > r.expires {
			delete(t.reserved, k)
		}
	}
}

// reservations devolve quantas reservas estão pendentes.
func (t *flowTable) reservations() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.reserved)
}

// parseConnIDRequest valida a requisição e devolve a 5-tupla e o instante do accept.
func parseConnIDRequest(data []byte) (l4 uint8, client, server netip.AddrPort, ts int64, err error) {
	l4, client, server, _, ts, err = parseConnIDRequestDCID(data)
	return l4, client, server, ts, err
}

// parseConnIDRequestDCID é o parseConnIDRequest com o DCID QUIC do fluxo (hex, minúsculo; "" sem ele).
func parseConnIDRequestDCID(data []byte) (l4 uint8, client, server netip.AddrPort, dcid string, ts int64, err error) {
	var req event.ConnIDRequest
	if err = json.Unmarshal(data, &req); err != nil {
		return 0, client, server, "", 0, fmt.Errorf("conn_id: %w", err)
	}
	dcid = strings.ToLower(req.Flow.QUICDCIDHex)
	switch req.Flow.L4 {
	case "tcp":
		l4 = protoTCP
	case "udp":
		l4 = protoUDP
	default:
		return 0, client, server, "", 0, fmt.Errorf("conn_id: l4 %q", req.Flow.L4)
	}
	if client, err = addrPort(req.Flow.SrcIP, req.Flow.SrcPort); err != nil {
		return 0, client, server, "", 0, err
	}
	if server, err = addrPort(req.Flow.DstIP, req.Flow.DstPort); err != nil {
		return 0, client, server, "", 0, err
	}
	if req.Ts != "" {
		if when, perr := time.Parse(time.RFC3339Nano, req.Ts); perr == nil {
			ts = when.UnixNano()
		}
	}
	return l4, client, server, dcid, ts, nil
}

// addrPort converte IP e porta; IPv4 mapeado em IPv6 (socket dual-stack) vira IPv4, como nos pacotes.
func addrPort(ip string, port int) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("conn_id: ip %q: %w", ip, err)
	}
	if port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("conn_id: port %d", port)
	}
	return netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(port)), nil
}

// handleConnID atende uma mensagem de fs.v1.store.conn_id. Requisição inválida fica sem resposta (o cliente
// segue com conn_id: unknown depois do timeout).
func (s *Store) handleConnID(m *nats.Msg) {
	data, err := replyConnID(s.ingest.flows, m.Data, time.Now().UnixNano())
	if errors.Is(err, errReservationsFull) {
		// teto de reservas (task 421): sem resposta e sem log por pedido; a métrica conta as recusas
		s.svc.Metrics.Add("store_conn_id_refused_total", 1)
		return
	}
	if err != nil {
		s.svc.Log.Warn("invalid conn_id request", "err", err)
		s.svc.Metrics.Add("store_conn_id_invalid_total", 1)
		return
	}
	if err := m.Respond(data); err != nil {
		s.svc.Log.Warn("conn_id reply", "err", err)
		return
	}
	s.svc.Metrics.Add("store_conn_id_requests_total", 1)
}

// replyConnID valida a requisição, reserva ou acha o conn_id na tabela de fluxos e devolve a resposta em JSON.
// now é o instante da chegada da requisição (ns), que conta o prazo da reserva.
func replyConnID(flows *flowTable, req []byte, now int64) ([]byte, error) {
	l4, client, server, dcid, ts, err := parseConnIDRequestDCID(req)
	if err != nil {
		return nil, err
	}
	id, reserved, err := flows.connIDFor(l4, client, server, dcid, ts, now)
	if err != nil {
		return nil, err
	}
	return json.Marshal(event.ConnIDReply{ConnID: id, Reserved: reserved})
}
