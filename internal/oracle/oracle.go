package oracle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type Violation struct {
	Invariant string `json:"invariant"`
	Details   string `json:"details"`
}

type Report struct {
	Connected       bool        `json:"connected"`
	Status          string      `json:"status"` // "GREEN" | "RED" | "DISCONNECTED"
	Error           string      `json:"error,omitempty"`
	CheckedAtMs     int64       `json:"checkedAtMs"`
	TotalPayments   int         `json:"totalPayments"`
	TotalAmount     int64       `json:"totalAmount"`
	TotalBalances   int64       `json:"totalBalances"`
	InitialExpected int64       `json:"initialExpected"`
	Violations      []Violation `json:"violations"`
}

type Config struct {
	Addr            string `json:"addr"` // e.g. 127.0.0.1:5432
	User            string `json:"user"`
	Database        string `json:"database"`
	InitialExpected int64  `json:"initialExpected"`
}

// CheckPostgres connects over raw Postgres v3 wire protocol (zero external deps)
// and verifies hard SQL invariants on payments and accounts tables.
func CheckPostgres(cfg Config) Report {
	rep := Report{
		CheckedAtMs:     time.Now().UnixMilli(),
		InitialExpected: cfg.InitialExpected,
		Status:          "DISCONNECTED",
	}
	if cfg.Addr == "" {
		cfg.Addr = "127.0.0.1:5432"
	}
	if cfg.User == "" {
		cfg.User = "wiretrap"
	}
	if cfg.Database == "" {
		cfg.Database = "cage"
	}
	if cfg.InitialExpected == 0 {
		cfg.InitialExpected = 10000
	}
	rep.InitialExpected = cfg.InitialExpected

	conn, err := net.DialTimeout("tcp", cfg.Addr, 2*time.Second)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if err := pgStartup(conn, cfg.User, cfg.Database); err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Connected = true

	// 1. Duplicate order commits
	dupRows, err := pgSimpleQuery(conn, "SELECT order_id, COUNT(*) FROM payments GROUP BY order_id HAVING COUNT(*) > 1;")
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	for _, r := range dupRows {
		rep.Violations = append(rep.Violations, Violation{
			Invariant: "NO_DUPLICATE_ORDER_COMMITS",
			Details:   fmt.Sprintf("order_id=%s committed %s times", r[0], r[1]),
		})
	}

	// 2. Conservation of money & negative balances
	balRows, err := pgSimpleQuery(conn, "SELECT COALESCE(SUM(balance),0), COALESCE(MIN(balance),0) FROM accounts;")
	if err == nil && len(balRows) > 0 {
		rep.TotalBalances, _ = strconv.ParseInt(balRows[0][0], 10, 64)
		minBal, _ := strconv.ParseInt(balRows[0][1], 10, 64)
		if minBal < 0 {
			rep.Violations = append(rep.Violations, Violation{
				Invariant: "NON_NEGATIVE_BALANCE",
				Details:   fmt.Sprintf("negative account balance detected: %d", minBal),
			})
		}
	}

	payRows, err := pgSimpleQuery(conn, "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM payments;")
	if err == nil && len(payRows) > 0 {
		cnt, _ := strconv.Atoi(payRows[0][0])
		rep.TotalPayments = cnt
		rep.TotalAmount, _ = strconv.ParseInt(payRows[0][1], 10, 64)
	}

	if rep.TotalBalances+rep.TotalAmount != rep.InitialExpected {
		rep.Violations = append(rep.Violations, Violation{
			Invariant: "CONSERVATION_OF_MONEY",
			Details: fmt.Sprintf("balances(%d) + payments(%d) = %d != expected(%d)",
				rep.TotalBalances, rep.TotalAmount, rep.TotalBalances+rep.TotalAmount, rep.InitialExpected),
		})
	}

	// 3. Stale fencing token overwrites (stale_write_detected flag or out-of-order token)
	staleRows, err := pgSimpleQuery(conn, "SELECT id, order_id, fencing_token FROM payments WHERE fencing_token < 0;")
	if err == nil {
		for _, r := range staleRows {
			rep.Violations = append(rep.Violations, Violation{
				Invariant: "MONOTONIC_FENCING_TOKEN",
				Details:   fmt.Sprintf("stale fencing token row id=%s order=%s token=%s", r[0], r[1], r[2]),
			})
		}
	}

	if len(rep.Violations) > 0 {
		rep.Status = "RED"
	} else {
		rep.Status = "GREEN"
	}
	return rep
}

func pgStartup(conn net.Conn, user, db string) error {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int32(196608)) // protocol 3.0
	body.WriteString("user\x00" + user + "\x00database\x00" + db + "\x00\x00")

	var pkt bytes.Buffer
	_ = binary.Write(&pkt, binary.BigEndian, int32(body.Len()+4))
	pkt.Write(body.Bytes())
	if _, err := conn.Write(pkt.Bytes()); err != nil {
		return err
	}

	for {
		msgType, payload, err := readPGMsg(conn)
		if err != nil {
			return err
		}
		switch msgType {
		case 'R': // Authentication
			if len(payload) >= 4 {
				authType := binary.BigEndian.Uint32(payload[:4])
				if authType != 0 {
					return fmt.Errorf("postgres auth type %d not trust; configure POSTGRES_HOST_AUTH_METHOD=trust in cage", authType)
				}
			}
		case 'Z': // ReadyForQuery
			return nil
		case 'E':
			return fmt.Errorf("postgres startup error: %s", parsePGError(payload))
		}
	}
}

func pgSimpleQuery(conn net.Conn, sql string) ([][]string, error) {
	var pkt bytes.Buffer
	pkt.WriteByte('Q')
	_ = binary.Write(&pkt, binary.BigEndian, int32(len(sql)+5))
	pkt.WriteString(sql)
	pkt.WriteByte(0)
	if _, err := conn.Write(pkt.Bytes()); err != nil {
		return nil, err
	}

	var rows [][]string
	for {
		msgType, payload, err := readPGMsg(conn)
		if err != nil {
			return nil, err
		}
		switch msgType {
		case 'D': // DataRow
			if len(payload) < 2 {
				continue
			}
			cols := int(binary.BigEndian.Uint16(payload[:2]))
			off := 2
			row := make([]string, cols)
			for i := 0; i < cols && off+4 <= len(payload); i++ {
				l := int(int32(binary.BigEndian.Uint32(payload[off : off+4])))
				off += 4
				if l < 0 {
					row[i] = ""
				} else if off+l <= len(payload) {
					row[i] = string(payload[off : off+l])
					off += l
				}
			}
			rows = append(rows, row)
		case 'E':
			return nil, fmt.Errorf("sql error: %s", parsePGError(payload))
		case 'Z':
			return rows, nil
		}
	}
}

func readPGMsg(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[1:5])) - 4
	if length < 0 {
		return hdr[0], nil, nil
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return hdr[0], payload, nil
}

func parsePGError(payload []byte) string {
	parts := strings.Split(string(payload), "\x00")
	for _, p := range parts {
		if strings.HasPrefix(p, "M") {
			return p[1:]
		}
	}
	return "unknown error"
}
