/**
 * SIP (RFC3261) Command Line Tool
 * (C) Copyright 2021-2026 Daniel-Constantin Mierla (asipto.com)
 * License: GPLv3
 */

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/bits"
	mathrand "math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"text/template"
	"time"

	"github.com/google/uuid"
	"github.com/miconda/sipexer/sgsip"
	"golang.org/x/net/websocket"
)

const sipexerVersion = "2.1.0"

// exit, return and error code values
const (
	SIPExerRetOK   = 0
	SIPExerRetDone = 1
	SIPExerRetErr  = -1

	// errors
	SIPExerErrTemplateRead        = -1000
	SIPExerErrTemplateData        = -1001
	SIPExerErrAuthCSVRead         = -1010
	SIPExerErrAuthCSVFormat       = -1011
	SIPExerErrFieldsFileRead      = -1020
	SIPExerErrFieldsFileFormat    = -1021
	SIPExerErrFieldsDefaultFormat = -1022
	SIPExerErrExpiresValue        = -1030
	SIPExerErrArgumentsNumber     = -1050
	SIPExerErrDestinationFormat   = -1060
	SIPExerErrURIFormat           = -1070
	SIPExerErrSIPMessageFormat    = -1080
	SIPExerErrSIPMessageToString  = -1081
	SIPExerErrSIPMessageFirstLine = -1082
	SIPExerErrSIPMessageResponse  = -1083
	SIPExerErrProtocolUnsuported  = -1090
	SIPExerErrHeaderAuthGet       = -1100
	SIPExerErrHeaderAuthParse     = -1101
	SIPExerErrHeaderAuthFailure   = -1102
	SIPExerErrResolveSrcUDPAddr   = -1120
	SIPExerErrResolveDstUDPAddr   = -1121
	SIPExerErrUDPSocket           = -1122
	SIPExerErrUDPDial             = -1123
	SIPExerErrUDPWrite            = -1124
	SIPExerErrUDPSetTimeout       = -1125
	SIPExerErrUDPICMPTimeout      = -1126
	SIPExerErrUDPReceiveTimeout   = -1127
	SIPExerErrResolveSrcTCPAddr   = -1140
	SIPExerErrResolveDstTCPAddr   = -1141
	SIPExerErrTCPDial             = -1142
	SIPExerErrTCPWrite            = -1143
	SIPExerErrTCPSetWriteTimeout  = -1144
	SIPExerErrTCPSetReadTimeout   = -1145
	SIPExerErrTCPRead             = -1146
	SIPExerErrTLSReadCertificates = -1150
	SIPExerErrTLSDial             = -1151
	SIPExerErrTLSWrite            = -1152
	SIPExerErrTLSSetReadTimeout   = -1153
	SIPExerErrTLSRead             = -1154
	SIPExerErrWSURLFormat         = -1160
	SIPExerErrWSOrigin            = -1161
	SIPExerErrWSDial              = -1162
	SIPExerErrWSWrite             = -1163
	SIPExerErrWSSetReadTimeout    = -1164
	SIPExerErrWSRead              = -1165
	SIPExerErrRandomKey           = -1170
	SIPExerErrAKAInvalidKey       = -1180
	SIPExerErrAKAInvalidOP        = -1181
	SIPExerErrAKAInvalidOPC       = -1182
	SIPExerErrAKAInvalidAMF       = -1183
	SIPExerErrAKAHeaderFailure    = -1184
	SIPExerErrRTPOptions          = -1190
	SIPExerErrRTPOffer            = -1191
	SIPExerErrRTPAnswer           = -1192
	SIPExerErrRTPSend             = -1193
)

var templateDefaultText string = `{{.method}} {{.ruri}} SIP/2.0
Via: SIP/2.0/{{.viaproto}} {{.viaaddr}}{{if .rport}};{{.rport}}{{end}}{{if .viaparams}};{{.viaparams}}{{end}}{{if .viabranch}};branch={{.viabranch}}{{end}}
From: {{if .fromhdr}}{{.fromhdr}}{{else}}{{if .fromuri}}{{.fromuri}}{{else}}{{if .fname}}"{{.fname}}" {{end}}<sip:{{if .fuser}}{{.fuser}}@{{end}}{{.fdomain}}>{{end}}{{if .fromtag}};tag={{.fromtag}}{{end}}{{end}}
To: {{if .tohdr}}{{.tohdr}}{{else}}{{if .touri}}{{.touri}}{{else}}{{if .tname}}"{{.tname}}" {{end}}<sip:{{if .tuser}}{{.tuser}}@{{end}}{{.tdomain}}>{{end}}{{if .totag}};tag={{.totag}}{{end}}{{end}}
Call-ID: {{.callid}}
CSeq: {{.cseqnum}} {{.method}}
{{if .subject}}Subject: {{.subject}}{{ "\n" }}{{end -}}
{{if .date}}Date: {{.date}}{{ "\n" }}{{end -}}
{{if .contacturi}}Contact: {{.contacturi}}{{if .contactparams}};{{.contactparams}}{{end}}{{ "\n" }}{{end -}}
{{if .expires}}Expires: {{.expires}}{{ "\n" }}{{end -}}
{{if .useragent}}User-Agent: {{.useragent}}{{ "\n" }}{{end -}}
{{if .maxforwards}}Max-Forwards: {{.maxforwards}}{{ "\n" }}{{end -}}
{{if .contenttype}}Content-Type: {{.contenttype}}{{ "\n" }}{{end -}}
Content-Length: 0

`

var templateDefaultMessageBody string = `Hello there!{{if .date}} The date is: {{.date}}.{{end}}`

var templateDefaultInviteBody string = `v=0{{.cr}}
o={{.sdpuser}} {{.sdpsessid}} {{.sdpsessversion}} IN {{.sdpaf}} {{.localip}}{{.cr}}
s=call{{.cr}}
c=IN {{.sdpaf}} {{.localip}}{{.cr}}
t=0 0{{.cr}}
m=audio {{.sdprtpport}} RTP/AVP 0 8 101{{.cr}}
a=rtpmap:0 pcmu/8000{{.cr}}
a=rtpmap:8 pcma/8000{{.cr}}
a=rtpmap:101 telephone-event/8000{{.cr}}
a=sendrecv{{.cr}}
`

var templateBody string = ""

var templateDefaultJSONFields string = `{
	"method": "OPTIONS",
	"fuser": "alice",
	"fdomain": "localhost",
	"tuser": "bob",
	"tdomain": "localhost",
	"viabranch": "$viabranchidr",
	"viaparams": "",
	"rport": "rport",
	"fromtag": "$uuid",
	"totag": "",
	"callid": "$uuid",
	"cseqnum": "$randseq",
	"contenttype": "",
	"date": "$daterfc1123",
	"maxforwards": "10",
	"sdpuser": "sipexer",
	"sdpsessid": "$timestamp",
	"sdpsessversion": "$timestamp",
	"sdpaf": "IP4",
	"sdprtpport": "$rand(20000,40000)"
}`

var templateFields = map[string]map[string]any{
	"FIELDS:EMPTY": {},
}

const (
	SIPExerDialogInit       = 0
	SIPExerDialogStarted    = 1
	SIPExerDialogEarly      = 2
	SIPExerDialogAnswered   = 3
	SIPExerDialogConfirmed  = 4
	SIPExerDialogCancelled  = 5
	SIPExerDialogTerminated = 6
)

type SIPExerConnUDP struct {
	SrcAddr *net.UDPAddr
	DstAddr *net.UDPAddr
	RcvAddr *net.UDPAddr
	Conn    *net.UDPConn
}

type SIPExerConnTCP struct {
	SrcAddr *net.TCPAddr
	DstAddr *net.TCPAddr
	Conn    *net.TCPConn
}

type SIPExerConnTLS struct {
	Conn *tls.Conn
}

type SIPExerConnWSS struct {
	Conn *websocket.Conn
}

type SIPExerDialog struct {
	Proto        string
	ProtoId      int
	LocalAddr    string
	TargetAddr   string
	RecvAddr     string
	AType        int
	Method       string
	MethodId     int
	LocalCSeq    int
	State        int
	FirstRequest *sgsip.SGSIPMessage
	LastRequest  *sgsip.SGSIPMessage
	AckRequest   *sgsip.SGSIPMessage
	LastResponse *sgsip.SGSIPMessage
	ConnUDP      *SIPExerConnUDP
	ConnTCP      *SIPExerConnTCP
	ConnTLS      *SIPExerConnTLS
	ConnWSS      *SIPExerConnWSS
	RecvBuf      []byte
	RecvN        int
	RecvRest     string
	TimeoutStep  int
	TimeoutVal   int
	Resend       bool
	SkipAuth     bool
	CallSelfBye  bool
	SessionWait  int
	AuthUser     string
	AuthPassword string

	TargetHostPort string
	TargetAFProto  string
	InitConnUDP    *net.UDPConn
	InDialogReq    []byte
	InDialogDNSReq []byte

	RTP    *SIPExerRTPSession
	RTPRet int

	// -udp-sockets: shared local socket, packets for this dialog's Call-IDs come on SharedRecv
	SharedUDP      *SIPExerSharedUDP
	SharedRecv     chan SIPExerSharedPacket
	SharedCallIDs  []string
	SharedDeadline time.Time
}

// SIPExerSharedPacket is one UDP packet routed from a shared socket to a dialog
type SIPExerSharedPacket struct {
	Data []byte
	Addr *net.UDPAddr
}

// SIPExerSharedUDP is one local UDP socket used by many dialogs (-udp-sockets)
type SIPExerSharedUDP struct {
	Conn    *net.UDPConn
	mu      sync.RWMutex
	dialogs map[string]chan SIPExerSharedPacket
}

var sharedUDPMu sync.Mutex
var sharedUDPPools = map[string][]*SIPExerSharedUDP{}
var sharedUDPNext uint64

// SIPExerSharedUDPGet returns the next socket of the pool for this family and local address,
// opening the pool on first use
func SIPExerSharedUDPGet(afProto string, srcAddr *net.UDPAddr) (*SIPExerSharedUDP, error) {
	key := afProto
	if srcAddr != nil {
		key += "/" + srcAddr.String()
	}
	sharedUDPMu.Lock()
	pool, ok := sharedUDPPools[key]
	if !ok {
		for i := 0; i < cliops.udpsockets; i++ {
			lAddr := srcAddr
			if srcAddr != nil && srcAddr.Port > 0 {
				// several sockets cannot share one port: use port, port+1, ...
				lAddr = &net.UDPAddr{IP: srcAddr.IP, Port: srcAddr.Port + i, Zone: srcAddr.Zone}
			}
			conn, err := net.ListenUDP(afProto, lAddr)
			if err != nil {
				for _, su := range pool {
					su.Conn.Close()
				}
				sharedUDPMu.Unlock()
				return nil, err
			}
			// many dialogs share the socket: ask for large kernel buffers (best effort)
			conn.SetReadBuffer(8 << 20)
			conn.SetWriteBuffer(8 << 20)
			su := &SIPExerSharedUDP{Conn: conn, dialogs: map[string]chan SIPExerSharedPacket{}}
			pool = append(pool, su)
			SIPExerPrintf(SIPExerLogInfo, "udp-sockets: shared socket %d on %s\n", i, conn.LocalAddr().String())
		}
		sharedUDPPools[key] = pool
		// Start readers only after every socket has opened successfully.
		for _, su := range pool {
			go su.readLoop()
		}
	}
	sharedUDPMu.Unlock()
	n := atomic.AddUint64(&sharedUDPNext, 1)
	return pool[(n-1)%uint64(len(pool))], nil
}

func (su *SIPExerSharedUDP) readLoop() {
	buf := make([]byte, 65535)
	for {
		n, addr, err := su.Conn.ReadFromUDP(buf)
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				return
			}
			continue
		}
		cid := SIPExerCallIDOf(buf[:n])
		su.mu.RLock()
		ch := su.dialogs[cid]
		su.mu.RUnlock()
		if ch == nil {
			SIPExerPrintf(SIPExerLogDebug, "udp-sockets: no dialog for call-id [%s] from %s - dropped\n", cid, addr)
			continue
		}
		pkt := SIPExerSharedPacket{Data: append([]byte(nil), buf[:n]...), Addr: addr}
		select {
		case ch <- pkt:
		default:
			// the dialog is not reading fast enough: drop, as a full socket buffer would
			SIPExerPrintf(SIPExerLogDebug, "udp-sockets: queue full for call-id [%s] from %s - dropped\n", cid, addr)
		}
	}
}

// SIPExerCallIDOf returns the Call-ID header value of a SIP message ("" if none)
func SIPExerCallIDOf(b []byte) string {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		var line []byte
		if i < 0 {
			line, b = b, nil
		} else {
			line, b = b[:i], b[i+1:]
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			// end of headers
			return ""
		}
		c := bytes.IndexByte(line, ':')
		if c <= 0 {
			continue
		}
		name := strings.TrimSpace(string(line[:c]))
		if strings.EqualFold(name, "Call-ID") || strings.EqualFold(name, "i") {
			return strings.TrimSpace(string(line[c+1:]))
		}
	}
	return ""
}

// SIPExerSharedRegister routes the Call-ID of an outgoing message to this dialog
func SIPExerSharedRegister(seDlg *SIPExerDialog, bmsg []byte) {
	cid := SIPExerCallIDOf(bmsg)
	if len(cid) == 0 {
		return
	}
	for _, c := range seDlg.SharedCallIDs {
		if c == cid {
			return
		}
	}
	seDlg.SharedCallIDs = append(seDlg.SharedCallIDs, cid)
	seDlg.SharedUDP.mu.Lock()
	seDlg.SharedUDP.dialogs[cid] = seDlg.SharedRecv
	seDlg.SharedUDP.mu.Unlock()
}

// SIPExerSharedRelease stops routing this dialog's Call-IDs; the shared socket stays open
func SIPExerSharedRelease(seDlg *SIPExerDialog) {
	seDlg.SharedUDP.mu.Lock()
	for _, c := range seDlg.SharedCallIDs {
		if seDlg.SharedUDP.dialogs[c] == seDlg.SharedRecv {
			delete(seDlg.SharedUDP.dialogs, c)
		}
	}
	seDlg.SharedUDP.mu.Unlock()
	seDlg.SharedCallIDs = nil
}

// SIPExerSharedRead waits for the next packet routed to the dialog until SharedDeadline
func SIPExerSharedRead(seDlg *SIPExerDialog) (*SIPExerSharedPacket, bool) {
	select {
	case p := <-seDlg.SharedRecv:
		return &p, true
	default:
	}
	if seDlg.SharedDeadline.IsZero() {
		p := <-seDlg.SharedRecv
		return &p, true
	}
	d := time.Until(seDlg.SharedDeadline)
	if d <= 0 {
		return nil, false
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case p := <-seDlg.SharedRecv:
		return &p, true
	case <-t.C:
		return nil, false
	}
}

type paramFieldsType map[string]string

func (m paramFieldsType) String() string {
	b := new(bytes.Buffer)
	for key, value := range m {
		fmt.Fprintf(b, "%s:%s\n", key, value)
	}
	return b.String()
}

func (m paramFieldsType) Set(value string) error {
	z := strings.SplitN(value, ":", 2)
	if len(z) > 1 {
		m[z[0]] = z[1]
	}
	return nil
}

var paramFields = make(paramFieldsType)
var paramFieldsU2 = make(paramFieldsType)

type paramFieldsUnsetType map[string]bool

func (m paramFieldsUnsetType) String() string {
	b := new(bytes.Buffer)
	for key := range m {
		fmt.Fprintf(b, "%s\n", key)
	}
	return b.String()
}

func (m paramFieldsUnsetType) Set(value string) error {
	v := strings.TrimSpace(value)
	if len(v) > 0 {
		m[v] = true
	}
	return nil
}

var paramFieldsUnset = make(paramFieldsUnsetType)
var paramFieldsUnsetU2 = make(paramFieldsUnsetType)

type headerFieldsType [][2]string

func (m *headerFieldsType) String() string {
	b := new(bytes.Buffer)
	for _, z := range *m {
		fmt.Fprintf(b, "%s:%s\n", z[0], z[1])
	}
	return b.String()
}

func (m *headerFieldsType) Set(value string) error {
	z := strings.SplitN(value, ":", 2)
	if len(z) > 1 {
		*m = append(*m, [2]string{z[0], z[1]})
	}
	return nil
}

var headerFields = make(headerFieldsType, 0)

type iVarMapType map[string]int

func (m iVarMapType) String() string {
	b := new(bytes.Buffer)
	for key, value := range m {
		fmt.Fprintf(b, "%s:%d\n", key, value)
	}
	return b.String()
}

func (m iVarMapType) Set(value string) error {
	z := strings.SplitN(value, ":", 2)
	if len(z) > 1 {
		m[z[0]], _ = strconv.Atoi(z[1])
	}
	return nil
}

var iVarMap = make(iVarMapType)

// CLIOptions - structure for command line options
type CLIOptions struct {
	method           string
	register         bool
	message          bool
	options          bool
	invite           bool
	info             bool
	subscribe        bool
	subscribesession bool
	publish          bool
	notify           bool
	cancel           bool
	ack              bool
	prack            bool
	kdmq             bool
	ruri             string
	ruser            string
	fuser            string
	fromuri          string
	tuser            string
	fdomain          string
	tdomain          string
	touri            string
	body             string
	nobody           bool
	contenttype      string
	localaddress     string
	resultfile       string
	rftlsinfo        bool
	useragent        string
	template         string
	templatebody     string
	templaterun      bool
	fields           string
	fieldseval       bool
	nocrlf           bool
	flagdefaults     bool
	templatedefaults bool
	timert1          int
	timert2          int
	timeout          int
	timeoutwrite     int
	timeoutconnect   int
	buffersize       int
	connectudp       bool
	af               int
	setdomains       bool
	setuser          bool
	tlsinsecure      bool
	tlscertificate   string
	tlskey           string
	wsorigin         string
	wsproto          string
	authuser         string
	authapassword    string
	authcsv          string
	authalg          string
	noval            string
	contacturi       string
	contactbuild     bool
	callidprefix     string
	registerparty    bool
	expires          string
	raw              bool
	noparse          bool
	verbosity        int
	nagios           bool
	ha1              bool
	coloroutput      bool
	colormessage     bool
	sessionwait      int
	runcount         int
	runbatch         int
	runbatchinterval int
	helpcommands     bool
	dnssrvprint      bool
	indialogdns      bool
	indialogdnsr     bool
	indialogsocket   bool
	udpsockets       int
	lateoffer        bool
	akauser          string
	akakey           string
	akaop            string
	akaopc           string
	akaamf           string
	callself         bool
	callusers        bool
	registerfirst    bool
	u2fuser          string
	u2fdomain        string
	u2target         string
	u2localaddress   string
	u2template       string
	u2templatebody   string
	u2fields         string
	u2authuser       string
	u2authapassword  string
	u2ha1            bool
	u2akakey         string
	u2akaop          string
	u2akaopc         string
	u2akaamf         string
	u2akauser        string
	ringtime         int
	callduration     int
	rtpfile          string
	rtpfilelaw       string
	rtptone          string
	rtpduration      int
	version          bool
}

var cliops = CLIOptions{
	method:           "",
	ruri:             "",
	fuser:            "",
	fromuri:          "",
	tuser:            "",
	touri:            "",
	fdomain:          "",
	tdomain:          "",
	body:             "",
	nobody:           false,
	contenttype:      "",
	localaddress:     "",
	resultfile:       "",
	rftlsinfo:        false,
	useragent:        "",
	template:         "",
	templatebody:     "",
	templaterun:      false,
	fields:           "",
	fieldseval:       false,
	nocrlf:           false,
	flagdefaults:     false,
	templatedefaults: false,
	timert1:          500,
	timert2:          4000,
	timeout:          32000,
	timeoutwrite:     4000,
	timeoutconnect:   32000,
	buffersize:       32 * 1024,
	connectudp:       false,
	af:               0,
	setdomains:       false,
	setuser:          false,
	tlsinsecure:      false,
	tlscertificate:   "",
	tlskey:           "",
	wsorigin:         "http://127.0.0.1",
	wsproto:          "sip",
	authuser:         "",
	authapassword:    "",
	authcsv:          "",
	authalg:          "first",
	noval:            "no",
	contacturi:       "",
	contactbuild:     false,
	callidprefix:     "",
	expires:          "",
	register:         false,
	message:          false,
	options:          false,
	invite:           false,
	info:             false,
	subscribe:        false,
	subscribesession: false,
	publish:          false,
	notify:           false,
	cancel:           false,
	ack:              false,
	prack:            false,
	kdmq:             false,
	registerparty:    false,
	raw:              false,
	noparse:          false,
	verbosity:        2,
	nagios:           false,
	ha1:              false,
	coloroutput:      false,
	colormessage:     false,
	sessionwait:      0,
	runcount:         1,
	runbatch:         0,
	runbatchinterval: 1000,
	dnssrvprint:      false,
	indialogdns:      false,
	indialogdnsr:     false,
	indialogsocket:   false,
	udpsockets:       0,
	lateoffer:        false,
	helpcommands:     false,
	version:          false,
	akauser:          "",
	akakey:           "",
	akaop:            "",
	akaopc:           "",
	akaamf:           "",
	callself:         false,
	callusers:        false,
	registerfirst:    false,
	u2fuser:          "",
	u2fdomain:        "",
	u2target:         "",
	u2localaddress:   "",
	u2template:       "",
	u2templatebody:   "",
	u2fields:         "",
	u2authuser:       "",
	u2authapassword:  "",
	u2ha1:            false,
	u2akakey:         "",
	u2akaop:          "",
	u2akaopc:         "",
	u2akaamf:         "",
	u2akauser:        "",
	ringtime:         2000,
	callduration:     10000,
	rtpfile:          "",
	rtpfilelaw:       "",
	rtptone:          "",
	rtpduration:      0,
}

func sipexer_help_commands() {
	fmt.Fprintf(os.Stderr, "  Examples:\n\n")
	fmt.Fprintf(os.Stderr, "    %s sipserver.com\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s tcp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -sd -xh \"X-My-Header:abcdefgh\" udp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -message -mb 'Hello!' -fuser alice -tuser bob -sd udp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -message -mb 'Hello!' -fuser alice -fv fname:Alice -tuser bob -fv tname:Bob -sd udp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -register -vl 3 -co -com -ex 60 -fuser alice -cb -ap \"abab...\" -ha1 -sd udp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -invite -vl 3 -co -com -fuser alice -tuser bob -cb -ap \"abab...\" -ha1 -sw 10000 -sd -su udp:sipserver.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "    %s -call-self -ring-time 2000 -call-duration 10000 -fuser alice -ex 60 -cb -sd -su udp:server.com:5060\n", filepath.Base(os.Args[0]))
	fmt.Fprintf(os.Stderr, "\n")
}

func printCLIOptions() {
	type CLIOptionDef struct {
		Ops      []string
		Usage    string
		DefValue string
		VType    string
	}
	var items []CLIOptionDef
	flag.VisitAll(func(f *flag.Flag) {
		var found bool = false
		for idx, it := range items {
			if it.Usage == f.Usage {
				found = true
				it.Ops = append(it.Ops, f.Name)
				items[idx] = it
			}
		}
		if !found {
			items = append(items, CLIOptionDef{
				Ops:      []string{f.Name},
				Usage:    f.Usage,
				DefValue: f.DefValue,
				VType:    fmt.Sprintf("%T", f.Value),
			})
		}
	})
	sort.Slice(items, func(i, j int) bool { return strings.ToLower(items[i].Ops[0]) < strings.ToLower(items[j].Ops[0]) })
	for _, val := range items {
		vtype := "val"
		if strings.HasSuffix(val.VType, "Value") {
			vtype = val.VType[6 : len(val.VType)-5]
		} else if strings.HasSuffix(val.VType, "Type") {
			vtype = val.VType[6 : len(val.VType)-4]
		}
		vtype = strings.TrimSuffix(vtype, "64")

		for _, opt := range val.Ops {
			if vtype == "bool" {
				fmt.Printf("  -%s\n", opt)
			} else {
				fmt.Printf("  -%s %s\n", opt, vtype)
			}
		}
		if vtype != "bool" && len(val.DefValue) > 0 {
			fmt.Printf("      %s [default: %s]\n", val.Usage, val.DefValue)
		} else {
			fmt.Printf("      %s\n", val.Usage)
		}
	}
}

// initialize application components
func init() {
	// command line arguments
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage of %s (v%s):\n\n", filepath.Base(os.Args[0]), sipexerVersion)
		fmt.Fprintf(os.Stderr, "    %s [options] [target]\n\n", filepath.Base(os.Args[0]))
		fmt.Fprintf(os.Stderr, "      * target can be: 'host', 'proto:host', 'host:port', 'proto:host:port' or sip-uri\n")
		fmt.Fprintf(os.Stderr, "      * some options have short and long version\n\n")
		printCLIOptions()
		fmt.Fprintf(os.Stderr, "\n")
		sipexer_help_commands()
		SIPExerExit(1)
	}
	flag.StringVar(&cliops.authapassword, "ap", cliops.authapassword, "authentication password")
	flag.StringVar(&cliops.authapassword, "auth-password", cliops.authapassword, "authentication password")
	flag.StringVar(&cliops.authalg, "auth-alg", cliops.authalg, "authenticate header selection: first | last | strong | algorithm-name")
	flag.StringVar(&cliops.authuser, "au", cliops.authuser, "authentication user")
	flag.StringVar(&cliops.authuser, "auth-user", cliops.authuser, "authentication user")
	flag.StringVar(&cliops.authcsv, "acsv", cliops.authcsv, "path to a csv file with 'user,password[,target]'")
	flag.StringVar(&cliops.authcsv, "auth-csv", cliops.authcsv, "path to a csv file with 'user,password[,target]'")
	flag.StringVar(&cliops.body, "mb", cliops.body, "message body")
	flag.StringVar(&cliops.body, "message-body", cliops.body, "message body")
	flag.StringVar(&cliops.contacturi, "contact-uri", cliops.contacturi, "contact header uri")
	flag.StringVar(&cliops.contacturi, "cu", cliops.contacturi, "contact header uri")
	flag.StringVar(&cliops.callidprefix, "call-id-prefix", cliops.callidprefix, "prefix added to generated Call-ID values")
	flag.StringVar(&cliops.callidprefix, "cip", cliops.callidprefix, "prefix added to generated Call-ID values")
	flag.StringVar(&cliops.contenttype, "content-type", cliops.contenttype, "content type")
	flag.StringVar(&cliops.contenttype, "ct", cliops.contenttype, "content type")
	flag.StringVar(&cliops.expires, "ex", cliops.expires, "expires header value")
	flag.StringVar(&cliops.expires, "expires", cliops.expires, "expires header value")
	flag.StringVar(&cliops.fdomain, "fd", cliops.fdomain, "From header URI domain")
	flag.StringVar(&cliops.fdomain, "fdomain", cliops.fdomain, "From header URI domain")
	flag.StringVar(&cliops.fields, "ff", cliops.fields, "path to the json fields file")
	flag.StringVar(&cliops.fields, "fields-file", cliops.fields, "path to the json fields file")
	flag.StringVar(&cliops.fromuri, "from-uri", cliops.fromuri, "From header URI")
	flag.StringVar(&cliops.fuser, "fu", cliops.fuser, "From header URI username")
	flag.StringVar(&cliops.fuser, "fuser", cliops.fuser, "From header URI username")
	flag.StringVar(&cliops.localaddress, "laddr", cliops.localaddress, "local address (`ip:port` or `:port`)")
	flag.StringVar(&cliops.localaddress, "local-address", cliops.localaddress, "local address (`ip:port` or `:port`)")
	flag.StringVar(&cliops.method, "method", cliops.method, "SIP method")
	flag.StringVar(&cliops.method, "mt", cliops.method, "SIP method")
	flag.StringVar(&cliops.noval, "no-val", cliops.noval, "no value string")
	flag.StringVar(&cliops.ruri, "ru", cliops.ruri, "request uri (r-uri)")
	flag.StringVar(&cliops.ruri, "ruri", cliops.ruri, "request uri (r-uri)")
	flag.StringVar(&cliops.resultfile, "result-file", cliops.resultfile, "path to write the exact exit result as JSON")
	flag.StringVar(&cliops.ruser, "rn", cliops.ruser, "request uri username for destination proxy address")
	flag.StringVar(&cliops.ruser, "ruser", cliops.ruser, "request uri username for destination proxy address")
	flag.StringVar(&cliops.tdomain, "td", cliops.tdomain, "To header URI domain")
	flag.StringVar(&cliops.tdomain, "tdomain", cliops.tdomain, "To header URI domain")
	flag.StringVar(&cliops.template, "template-file", cliops.template, "path to template file")
	flag.StringVar(&cliops.template, "tf", cliops.template, "path to template file")
	flag.StringVar(&cliops.templatebody, "tbf", cliops.templatebody, "path to template file for body")
	flag.StringVar(&cliops.templatebody, "template-body-file", cliops.templatebody, "path to template file for body")
	flag.StringVar(&cliops.tlscertificate, "tc", cliops.tlscertificate, "path to TLS public certificate")
	flag.StringVar(&cliops.tlscertificate, "tls-certificate", cliops.tlscertificate, "path to TLS public certificate")
	flag.StringVar(&cliops.tlskey, "tk", cliops.tlskey, "path to TLS private key")
	flag.StringVar(&cliops.tlskey, "tls-key", cliops.tlskey, "path to TLS private key")
	flag.StringVar(&cliops.touri, "to-uri", cliops.touri, "To header URI")
	flag.StringVar(&cliops.tuser, "tu", cliops.tuser, "To header URI username")
	flag.StringVar(&cliops.tuser, "tuser", cliops.tuser, "To header URI username")
	flag.StringVar(&cliops.useragent, "ua", cliops.useragent, "user agent value")
	flag.StringVar(&cliops.useragent, "user-agent", cliops.useragent, "user agent value")
	flag.StringVar(&cliops.wsorigin, "websocket-origin", cliops.wsorigin, "websocket origin http url")
	flag.StringVar(&cliops.wsorigin, "wso", cliops.wsorigin, "websocket origin http url")
	flag.StringVar(&cliops.wsproto, "websocket-proto", cliops.wsproto, "websocket sub-protocol")
	flag.StringVar(&cliops.wsproto, "wsp", cliops.wsproto, "websocket sub-protocol")
	flag.StringVar(&cliops.akauser, "aka-user", cliops.akauser, "aka authentication user name")
	flag.StringVar(&cliops.akakey, "aka-key", cliops.akakey, "aka authentication user key - k")
	flag.StringVar(&cliops.akaop, "aka-op", cliops.akaop, "aka authentication operator key - op")
	flag.StringVar(&cliops.akaopc, "aka-opc", cliops.akaopc, "aka authentication operator derived key - opc")
	flag.StringVar(&cliops.akaamf, "aka-amf", cliops.akaamf, "aka authentication management field - amf")
	flag.StringVar(&cliops.u2fuser, "ua2-fuser", cliops.u2fuser, "second user From header URI username")
	flag.StringVar(&cliops.u2fdomain, "ua2-fdomain", cliops.u2fdomain, "second user From header URI domain")
	flag.StringVar(&cliops.u2target, "ua2-target", cliops.u2target, "second user REGISTER destination (defaults to the primary target)")
	flag.StringVar(&cliops.u2localaddress, "ua2-local-address", cliops.u2localaddress, "second user local address (`ip:port` or `:port`)")
	flag.StringVar(&cliops.u2localaddress, "ua2-laddr", cliops.u2localaddress, "second user local address (`ip:port` or `:port`)")
	flag.StringVar(&cliops.u2template, "ua2-template-file", cliops.u2template, "second user path to template file")
	flag.StringVar(&cliops.u2templatebody, "ua2-template-body-file", cliops.u2templatebody, "second user path to template file for body")
	flag.StringVar(&cliops.u2fields, "ua2-fields-file", cliops.u2fields, "second user path to json fields file")
	flag.StringVar(&cliops.u2authuser, "ua2-auth-user", cliops.u2authuser, "second user authentication user")
	flag.StringVar(&cliops.u2authapassword, "ua2-auth-password", cliops.u2authapassword, "second user authentication password")
	flag.StringVar(&cliops.u2akauser, "ua2-aka-user", cliops.u2akauser, "second user aka authentication user name")
	flag.StringVar(&cliops.u2akakey, "ua2-aka-key", cliops.u2akakey, "second user aka authentication user key - k")
	flag.StringVar(&cliops.u2akaop, "ua2-aka-op", cliops.u2akaop, "second user aka authentication operator key - op")
	flag.StringVar(&cliops.u2akaopc, "ua2-aka-opc", cliops.u2akaopc, "second user aka authentication operator derived key - opc")
	flag.StringVar(&cliops.u2akaamf, "ua2-aka-amf", cliops.u2akaamf, "second user aka authentication management field - amf")
	flag.StringVar(&cliops.rtpfile, "rtp-file", cliops.rtpfile, "send audio as RTP after INVITE is answered, from a WAV (8000 Hz mono, 16-bit PCM or G.711) or a raw G.711 file (.ulaw/.pcmu, .alaw/.pcma)")
	flag.StringVar(&cliops.rtpfilelaw, "rtp-file-law", cliops.rtpfilelaw, "G.711 law of a raw rtp-file: pcmu | pcma (default from file extension)")
	flag.StringVar(&cliops.rtptone, "rtp-tone", cliops.rtptone, "send a sine tone as RTP after INVITE is answered: 'frequency[:duration]' (Hz, ms; defaults 1000:5000, max duration 3600000)")

	flag.BoolVar(&cliops.ack, "ack", cliops.ack, "set method to ACK")
	flag.BoolVar(&cliops.cancel, "cancel", cliops.cancel, "set method to CANCEL")
	flag.BoolVar(&cliops.colormessage, "color-message", cliops.colormessage, "color SIP message output")
	flag.BoolVar(&cliops.colormessage, "com", cliops.colormessage, "color SIP message output")
	flag.BoolVar(&cliops.coloroutput, "co", cliops.coloroutput, "color output")
	flag.BoolVar(&cliops.coloroutput, "color-output", cliops.coloroutput, "color output")
	flag.BoolVar(&cliops.connectudp, "connect-udp", cliops.connectudp, "attempt first a connect for UDP (dial ICMP connect)")
	flag.BoolVar(&cliops.callself, "call-self", cliops.callself, "perform REGISTER then self-call scenario")
	flag.BoolVar(&cliops.callself, "cs", cliops.callself, "perform REGISTER then self-call scenario")
	flag.BoolVar(&cliops.callusers, "call-user", cliops.callusers, "perform call scenario between two users")
	flag.BoolVar(&cliops.contactbuild, "cb", cliops.contactbuild, "build contact header based on local address")
	flag.BoolVar(&cliops.contactbuild, "contact-build", cliops.contactbuild, "build contact header based on local address")
	flag.BoolVar(&cliops.dnssrvprint, "dns-srv-print", cliops.dnssrvprint, "print DNS SRV records")
	flag.BoolVar(&cliops.indialogdns, "in-dialog-dns", cliops.indialogdns, "send each new request to a random address of the FQDN target, from its DNS answer cached for 60 s (UDP only)")
	flag.BoolVar(&cliops.indialogdns, "idd", cliops.indialogdns, "send each new request to a random address of the FQDN target, from its DNS answer cached for 60 s (UDP only)")
	flag.BoolVar(&cliops.indialogdnsr, "in-dialog-dns-retrans", cliops.indialogdnsr, "send each retransmission to a random address of the FQDN target, from its DNS answer cached for 60 s (UDP only)")
	flag.BoolVar(&cliops.indialogdnsr, "iddr", cliops.indialogdnsr, "send each retransmission to a random address of the FQDN target, from its DNS answer cached for 60 s (UDP only)")
	flag.BoolVar(&cliops.indialogsocket, "in-dialog-socket", cliops.indialogsocket, "send each in-dialog request from a new local socket (UDP only)")
	flag.BoolVar(&cliops.indialogsocket, "ids", cliops.indialogsocket, "send each in-dialog request from a new local socket (UDP only)")
	flag.IntVar(&cliops.udpsockets, "udp-sockets", cliops.udpsockets, "UDP: share this many local sockets between all dialogs, received packets are routed by Call-ID (0 = one socket per dialog)")
	flag.BoolVar(&cliops.fieldseval, "fe", cliops.fieldseval, "evaluate expression in fields file")
	flag.BoolVar(&cliops.fieldseval, "fields-eval", cliops.fieldseval, "evaluate expression in fields file")
	flag.BoolVar(&cliops.flagdefaults, "flag-defaults", cliops.flagdefaults, "print flag (cli param) default values")
	flag.BoolVar(&cliops.flagdefaults, "fvd", cliops.flagdefaults, "print flag (cli param) default values")
	flag.BoolVar(&cliops.ha1, "ha1", cliops.ha1, "authentication password is in HA1 format")
	flag.BoolVar(&cliops.u2ha1, "ua2-ha1", cliops.u2ha1, "second user authentication password is in HA1 format")
	flag.BoolVar(&cliops.info, "info", cliops.info, "set method to INFO")
	flag.BoolVar(&cliops.invite, "i", cliops.invite, "set method to INVITE")
	flag.BoolVar(&cliops.invite, "invite", cliops.invite, "set method to INVITE")
	flag.BoolVar(&cliops.kdmq, "kdmq", cliops.kdmq, "set method to KDMQ")
	flag.BoolVar(&cliops.lateoffer, "late-offer", cliops.lateoffer, "enable SDP late offer mode")
	flag.BoolVar(&cliops.message, "m", cliops.message, "set method to MESSAGE")
	flag.BoolVar(&cliops.message, "message", cliops.message, "set method to MESSAGE")
	flag.BoolVar(&cliops.nagios, "nagios", cliops.nagios, "nagios plugin exit codes")
	flag.BoolVar(&cliops.nobody, "no-body", cliops.nobody, "no body for message or invite")
	flag.BoolVar(&cliops.nocrlf, "no-crlf", cliops.nocrlf, "do not replace '\\n' with '\\r\\n' inside the data to be sent (true|false)")
	flag.BoolVar(&cliops.noparse, "no-parse", cliops.noparse, "no SIP message parsing of input template result")
	flag.BoolVar(&cliops.notify, "notify", cliops.notify, "set method to NOTIFY")
	flag.BoolVar(&cliops.options, "o", cliops.options, "set method to OPTIONS")
	flag.BoolVar(&cliops.options, "options", cliops.options, "set method to OPTIONS")
	flag.BoolVar(&cliops.prack, "prack", cliops.prack, "set method to PRACK")
	flag.BoolVar(&cliops.rftlsinfo, "rf-tls-info", cliops.rftlsinfo, "include peer TLS metadata in the result file")
	flag.BoolVar(&cliops.publish, "publish", cliops.publish, "set method to PUBLISH")
	flag.BoolVar(&cliops.raw, "raw", cliops.registerparty, "sent raw template content (no evaluation)")
	flag.BoolVar(&cliops.register, "r", cliops.register, "set method to REGISTER")
	flag.BoolVar(&cliops.register, "register", cliops.register, "set method to REGISTER")
	flag.BoolVar(&cliops.registerfirst, "register-first", cliops.registerfirst, "register the From user before sending the first request")
	flag.BoolVar(&cliops.registerparty, "register-party", cliops.registerparty, "register a third party To user")
	flag.BoolVar(&cliops.setdomains, "sd", cliops.setdomains, "set From/To domains based on R-URI")
	flag.BoolVar(&cliops.setdomains, "set-domains", cliops.setdomains, "set From/To domains based on R-URI")
	flag.BoolVar(&cliops.setuser, "set-user", cliops.setuser, "set R-URI user to To-URI user for destination proxy address")
	flag.BoolVar(&cliops.setuser, "su", cliops.setuser, "set R-URI user to To-URI user for destination proxy address")
	flag.BoolVar(&cliops.subscribe, "subscribe", cliops.subscribe, "set method to SUBSCRIBE")
	flag.BoolVar(&cliops.subscribesession, "subscribe-session", cliops.subscribesession, "set method to SUBSCRIBE and wait for NOTIFY requests for sessionwait interval, refreshing before expires and re-subscribing after a failure")
	flag.BoolVar(&cliops.templatedefaults, "template-defaults", cliops.templatedefaults, "print default (internal) template data")
	flag.BoolVar(&cliops.templatedefaults, "tpd", cliops.templatedefaults, "print default (internal) template data")
	flag.BoolVar(&cliops.templaterun, "template-run", cliops.templaterun, "run template execution and print the result")
	flag.BoolVar(&cliops.templaterun, "tpr", cliops.templaterun, "run template execution and print the result")
	flag.BoolVar(&cliops.tlsinsecure, "ti", cliops.tlsinsecure, "skip tls certificate validation (true|false)")
	flag.BoolVar(&cliops.tlsinsecure, "tls-insecure", cliops.tlsinsecure, "skip tls certificate validation (true|false)")

	flag.IntVar(&cliops.af, "af", cliops.af, "enforce address family for socket (4 or 6)")
	flag.IntVar(&cliops.runcount, "rc", cliops.runcount, "how many times to recreate and send the message")
	flag.IntVar(&cliops.runcount, "run-count", cliops.runcount, "how many times to recreate and send the message")
	flag.IntVar(&cliops.runbatch, "rb", cliops.runbatch, "run-batch injector: number of scenarios to spawn on each interval (basic send scenarios only)")
	flag.IntVar(&cliops.runbatch, "run-batch", cliops.runbatch, "run-batch injector: number of scenarios to spawn on each interval (basic send scenarios only)")
	flag.IntVar(&cliops.runbatchinterval, "rbi", cliops.runbatchinterval, "run-batch injector: milliseconds between spawning run batches")
	flag.IntVar(&cliops.runbatchinterval, "run-batch-interval", cliops.runbatchinterval, "run-batch injector: milliseconds between spawning run batches")
	flag.IntVar(&cliops.ringtime, "ring-time", cliops.ringtime, "ringing time in milliseconds before 200 OK in self-call mode")
	flag.IntVar(&cliops.ringtime, "rt", cliops.ringtime, "ringing time in milliseconds before 200 OK in self-call mode")
	flag.IntVar(&cliops.callduration, "call-duration", cliops.callduration, "call duration in milliseconds before BYE in self-call mode")
	flag.IntVar(&cliops.callduration, "cd", cliops.callduration, "call duration in milliseconds before BYE in self-call mode")
	flag.IntVar(&cliops.rtpduration, "rtp-duration", cliops.rtpduration, "stop sending RTP after this many milliseconds (0: end of audio)")
	flag.IntVar(&cliops.sessionwait, "sessionwait", cliops.sessionwait, "time in millisecons to wait for a session")
	flag.IntVar(&cliops.sessionwait, "sw", cliops.sessionwait, "time in millisecons to wait for a session")
	flag.IntVar(&cliops.timeout, "timeout", cliops.timeout, "timeout waiting to receive data (milliseconds)")
	flag.IntVar(&cliops.timeoutconnect, "timeout-connect", cliops.timeoutconnect, "timeout for connecting to remote server (milliseconds)")
	flag.IntVar(&cliops.timeoutwrite, "timeout-write", cliops.timeoutwrite, "timeout to write data to socket (milliseconds)")
	flag.IntVar(&cliops.timert1, "timer-t1", cliops.timert1, "value of t1 timer (milliseconds)")
	flag.IntVar(&cliops.timert2, "timer-t2", cliops.timert2, "value of t2 timer (milliseconds)")
	flag.IntVar(&cliops.verbosity, "verbosity", cliops.verbosity, "verbosity level (0..3)")
	flag.IntVar(&cliops.verbosity, "vl", cliops.verbosity, "verbosity level (0..3)")

	flag.Var(&headerFields, "extra-header", "extra header in format 'name:body' (can be provided many times)")
	flag.Var(&headerFields, "xh", "extra header in format 'name:body' (can be provided many times)")
	flag.Var(&iVarMap, "int-val", "integer value in format 'name:value' (can be provided many times)")
	flag.Var(&iVarMap, "iv", "integer value in format 'name:value' (can be provided many times)")
	flag.Var(&paramFields, "field-val", "field value in format 'name:value' (can be provided many times)")
	flag.Var(&paramFields, "fv", "field value in format 'name:value' (can be provided many times)")
	flag.Var(&paramFieldsUnset, "field-unset", "field name to unset value (can be provided many times)")
	flag.Var(&paramFieldsUnset, "fvu", "field name to unset value (can be provided many times)")
	flag.Var(&paramFieldsU2, "ua2-field-val", "second user field value in format 'name:value' (can be provided many times)")
	flag.Var(&paramFieldsUnsetU2, "ua2-field-unset", "second user field name to unset value (can be provided many times)")

	flag.BoolVar(&cliops.helpcommands, "help-commands", cliops.helpcommands, "print help with command examples")
	flag.BoolVar(&cliops.helpcommands, "hc", cliops.helpcommands, "print help with command examples")
	flag.BoolVar(&cliops.version, "version", cliops.version, "print version")
	flag.BoolVar(&cliops.version, "v", cliops.version, "print version")
}

// sipexer application
func main() {
	var tret int

	flag.Parse()

	fmt.Printf("\n")

	if cliops.version {
		fmt.Printf("%s v%s\n\n", filepath.Base(os.Args[0]), sipexerVersion)
		SIPExerExit(SIPExerRetDone)
	}
	if cliops.helpcommands {
		sipexer_help_commands()
		SIPExerExit(SIPExerRetDone)
	}
	if cliops.templatedefaults {
		fmt.Printf("  - Default SIP request template:\n\n")
		fmt.Println(templateDefaultText)
		fmt.Printf("\n  - Default field values:\n\n")
		fmt.Println(templateDefaultJSONFields)
		fmt.Printf("\n  - Default SIP MESSAGE body template:\n\n")
		fmt.Println(templateDefaultMessageBody)
		fmt.Printf("\n  - Default SIP INVITE body template:\n\n")
		fmt.Println(templateDefaultInviteBody)
		SIPExerExit(SIPExerRetDone)
	}
	if cliops.callself && cliops.callusers {
		SIPExerPrintf(SIPExerLogError, "call-self and call-user cannot be enabled at the same time\n")
		SIPExerExit(SIPExerRetErr)
	}
	if cliops.callself && cliops.indialogsocket {
		SIPExerPrintf(SIPExerLogError, "call-self and in-dialog-socket cannot be enabled at the same time\n")
		SIPExerExit(SIPExerRetErr)
	}
	if cliops.udpsockets < 0 {
		SIPExerPrintf(SIPExerLogError, "udp-sockets cannot be negative\n")
		SIPExerExit(SIPExerRetErr)
	}
	if cliops.udpsockets > 0 && (cliops.callself || cliops.callusers || cliops.indialogsocket || cliops.connectudp) {
		SIPExerPrintf(SIPExerLogError, "udp-sockets cannot be used with call-self, call-user, in-dialog-socket or connect-udp\n")
		SIPExerExit(SIPExerRetErr)
	}
	if cliops.flagdefaults {
		flag.PrintDefaults()
		SIPExerExit(SIPExerRetDone)
	}
	// enable file name and line numbers in logging
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	if cliops.dnssrvprint {
		if len(flag.Args()) < 1 {
			SIPExerPrintf(SIPExerLogError, "domain argument not provided\n")
			SIPExerExit(SIPExerRetErr)
		}
		var dqProtos []string
		if len(flag.Args()) == 1 {
			dqProtos = append(dqProtos, "udp", "tcp", "tls", "sctp")
		} else {
			dqProtos = append(dqProtos, flag.Arg(0))
		}
		for _, proto := range dqProtos {
			cname, srvs, err := net.LookupSRV("sip", proto, flag.Arg(len(flag.Args())-1))
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "\nerror: %v\n\n", err)
			} else {
				fmt.Printf("cname: %s\n", cname)
				for _, srv := range srvs {
					fmt.Printf("_sip.%s.%s => %v:%v (%d:%d)\n", proto, flag.Arg(len(flag.Args())-1),
						srv.Target, srv.Port, srv.Priority, srv.Weight)
				}
			}
		}
		SIPExerExit(SIPExerRetDone)
	}

	tplstr, terr := SIPExerLoadTemplates()
	if terr != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", terr)
		SIPExerExit(SIPExerErrTemplateRead)
	}

	if cliops.runcount > 1 && len(cliops.localaddress) > 0 {
		SIPExerPrintf(SIPExerLogError, "local address parameter is ignored when run count is greater than 1\n")
		cliops.localaddress = ""
	}

	// auth csv injector
	if tret := SIPExerLoadAuthCSV(); tret != SIPExerRetOK {
		SIPExerExit(tret)
	}

	// rtp audio source
	if sipexerRTPAudio, terr = SIPExerRTPLoadAudio(); terr != nil {
		SIPExerPrintf(SIPExerLogError, "rtp: %v\n", terr)
		SIPExerExit(SIPExerErrRTPOptions)
	}
	if sipexerRTPAudio != nil && (cliops.callself || cliops.callusers || cliops.runbatch > 0) {
		SIPExerPrintf(SIPExerLogError, "rtp options cannot be used with call-self, call-user or run-batch\n")
		SIPExerExit(SIPExerErrRTPOptions)
	}

	// run-batch injector
	if cliops.runbatch > 0 {
		tret = SIPExerRunBatch(tplstr)
		SIPExerExit(tret)
	}

	for r := 0; r < cliops.runcount; r++ {
		tret = SIPExerRunScenario(tplstr, r)
	}

	SIPExerExit(tret)
}

// SIPExerRunScenario builds fresh data for fresh scenario
func SIPExerRunScenario(tplstr string, scenarioIndex int) int {
	var err error
	var ok bool
	var tret int
	var target string

	SIPExerResetSIPStatus()
	SIPExerResetTLSInfo()
	SIPExerResetRTPInfo()

	tplfields := make(map[string]any)

	SIPExerPrepareTemplateFields(tplfields)

	// per-scenario credential injection from --auth-csv file
	if len(authCredentials) > 0 {
		ac := authCredentials[scenarioIndex%len(authCredentials)]
		tplfields["fuser"] = ac.User
		tplfields["authuser"] = ac.User
		tplfields["authpassword"] = ac.Password
		target = ac.Target
	}

	var wsurlp *url.URL = nil
	dstAddr := "udp:127.0.0.1:5060"
	if len(target) > 0 {
		dstAddr = target
	} else if len(flag.Args()) > 0 {
		if len(flag.Args()) == 1 {
			dstAddr = flag.Arg(0)
		} else if len(flag.Args()) == 2 {
			dstAddr = "udp:" + flag.Arg(0) + ":" + flag.Arg(1)
		} else if len(flag.Args()) == 3 {
			dstAddr = flag.Arg(0) + ":" + flag.Arg(1) + ":" + flag.Arg(2)
		} else {
			SIPExerPrintf(SIPExerLogError, "invalid number of arguments : %d [%v]\n",
				len(flag.Args()), flag.Args())
			SIPExerExit(SIPExerErrArgumentsNumber)
		}
	}

	// normalize ws/wss target
	if strings.HasPrefix(dstAddr, "wss:") && !strings.HasPrefix(dstAddr, "wss://") {
		dstAddr = "wss://" + strings.TrimPrefix(dstAddr, "wss:")
	} else if strings.HasPrefix(dstAddr, "ws:") && !strings.HasPrefix(dstAddr, "ws://") {
		dstAddr = "ws://" + strings.TrimPrefix(dstAddr, "ws:")
	}
	if strings.HasPrefix(dstAddr, "wss://") || strings.HasPrefix(dstAddr, "ws://") {
		if wsurlp, err = url.Parse(dstAddr); err != nil {
			SIPExerPrintf(SIPExerLogError, "invalid websocket target: %v\n", dstAddr)
			SIPExerExit(SIPExerErrWSURLFormat)
		}
		if strings.HasPrefix(dstAddr, "wss://") {
			dstAddr = "wss:" + wsurlp.Host
		} else {
			dstAddr = "ws:" + wsurlp.Host
		}
	}

	var dstSockAddr = sgsip.SGSIPSocketAddress{}
	var dstURI = sgsip.SGSIPURI{}
	if sgsip.SGSIPParseSocketAddress(dstAddr, &dstSockAddr) != sgsip.SGSIPRetOK {
		if sgsip.SGSIPParseURI(dstAddr, &dstURI) != sgsip.SGSIPRetOK {
			SIPExerPrintf(SIPExerLogError, "invalid destination address: %s\n", dstAddr)
			SIPExerExit(SIPExerErrDestinationFormat)
		} else {
			SIPExerPrintf(SIPExerLogDebug, "parsed SIP URI argument (%+v)\n", dstURI)
			sgsip.SGSIPURIToSocketAddress(&dstURI, &dstSockAddr)
		}
	} else {
		SIPExerPrintf(SIPExerLogDebug, "parsed socket address argument (%+v)\n", dstSockAddr)
		if cliops.setuser {
			_, ok = tplfields["tuser"]
			if ok {
				sgsip.SGSocketAddressToSIPURI(&dstSockAddr, fmt.Sprint(tplfields["tuser"]), 0, &dstURI)
			} else {
				sgsip.SGSocketAddressToSIPURI(&dstSockAddr, cliops.ruser, 0, &dstURI)
			}
		} else {
			sgsip.SGSocketAddressToSIPURI(&dstSockAddr, cliops.ruser, 0, &dstURI)
		}
	}
	if len(cliops.ruri) > 0 {
		tplfields["ruri"] = cliops.ruri
	} else {
		_, ok = tplfields["ruri"]
		if !ok {
			tplfields["ruri"] = dstURI.Val
		}
	}
	if cliops.setdomains {
		var rURI = sgsip.SGSIPURI{}
		if sgsip.SGSIPParseURI(fmt.Sprint(tplfields["ruri"]), &rURI) != sgsip.SGSIPRetOK {
			SIPExerPrintf(SIPExerLogError, "invalid ruri: %v\n", tplfields["ruri"])
			SIPExerExit(SIPExerErrURIFormat)
		}
		tplfields["fdomain"] = rURI.Addr
		tplfields["tdomain"] = rURI.Addr
	}

	if cliops.templaterun {
		lTAddr := ""
		if len(cliops.localaddress) > 0 {
			lTAddr = cliops.localaddress
		} else {
			lTAddr = "127.0.0.1:55060"
		}
		var msgVal sgsip.SGSIPMessage = sgsip.SGSIPMessage{}
		var smsg string = ""
		tret = SIPExerPrepareMessage(tplstr, tplfields, dstSockAddr.Proto, lTAddr, dstSockAddr.Addr+":"+dstSockAddr.Port, &msgVal)
		if tret != 0 {
			SIPExerExit(tret)
		}
		smsg = msgVal.Data
		msgVal = sgsip.SGSIPMessage{}
		if sgsip.SGSIPParseMessage(smsg, &msgVal) != sgsip.SGSIPRetOK {
			SIPExerPrintf(SIPExerLogError, "failed to parse sip message\n%+v\n\n", smsg)
			SIPExerExit(SIPExerErrSIPMessageFormat)
		}
		if cliops.verbosity > 0 {
			fmt.Printf("%+v\n\n", smsg)
			fmt.Printf("%+v\n\n", msgVal)
		}

		if cliops.runcount > 1 {
			return SIPExerRetDone
		}
		SIPExerExit(SIPExerRetDone)
	}

	if !SIPExerTargetProtoSupported(dstSockAddr.ProtoId) {
		SIPExerPrintf(SIPExerLogError, "transport protocol not supported yet for target %s\n", dstAddr)
		SIPExerExit(SIPExerErrProtocolUnsuported)
	}
	if sipexerRTPAudio != nil && (!cliops.invite || dstSockAddr.ProtoId == sgsip.ProtoWS || dstSockAddr.ProtoId == sgsip.ProtoWSS) {
		SIPExerPrintf(SIPExerLogError, "rtp options require INVITE (-invite) over udp, tcp or tls targets (no WebRTC media for ws/wss)\n")
		SIPExerExit(SIPExerErrRTPOptions)
	}
	if cliops.callusers {
		tret = SIPExerRunCallUsers(dstSockAddr, wsurlp, tplstr, tplfields)
	} else if cliops.callself {
		tret = SIPExerRunCallSelf(dstSockAddr, wsurlp, tplstr, tplfields)
	} else if cliops.registerfirst {
		tret = SIPExerRunRegisterFirst(dstSockAddr, wsurlp, tplstr, tplfields)
	} else {
		tret = SIPExerRunSend(dstSockAddr, wsurlp, tplstr, tplfields)
	}
	return tret
}

// SIPExerRunBatch implements an open-loop, SIPp-style run-batch injector
func SIPExerRunBatch(tplstr string) int {
	if cliops.runbatch <= 0 {
		// unreachable via the -rb>0 opt-in gate in main, kept as a defensive guard
		SIPExerPrintf(SIPExerLogError, "run-batch injector requires -rb (>0)\n")
		return SIPExerRetErr
	}
	if cliops.runbatchinterval <= 0 {
		SIPExerPrintf(SIPExerLogError, "run-batch injector requires -rbi (>0), got %d\n", cliops.runbatchinterval)
		return SIPExerRetErr
	}
	if cliops.callself || cliops.callusers || cliops.registerfirst {
		SIPExerPrintf(SIPExerLogError, "run-batch injector (-rb/-rbi) supports basic send scenarios only, not call-self/call-user/register-first\n")
		return SIPExerRetErr
	}
	if cliops.templaterun {
		SIPExerPrintf(SIPExerLogError, "run-batch injector (-rb/-rbi) cannot be combined with template-run\n")
		return SIPExerRetErr
	}

	// number of batches, rounded up; the last batch is trimmed so exactly rc scenarios run
	nbatches := (cliops.runcount + cliops.runbatch - 1) / cliops.runbatch
	if nbatches <= 0 {
		SIPExerPrintf(SIPExerLogError, "run-batch injector: -rc (%d) must be > 0\n", cliops.runcount)
		return SIPExerRetErr
	}

	warmFields := make(map[string]any)
	SIPExerPrepareTemplateFields(warmFields)
	if len(cliops.authuser) == 0 {
		cliops.authuser = fmt.Sprint(warmFields["fuser"])
	}

	SIPExerPrintf(SIPExerLogInfo, "run-batch injector: %d batches of up to %d every %d ms, total %d\n",
		nbatches, cliops.runbatch, cliops.runbatchinterval, cliops.runcount)

	var wg sync.WaitGroup
	spawned := 0
	for b := 0; b < nbatches; b++ {
		batch := cliops.runbatch
		if spawned+batch > cliops.runcount {
			batch = cliops.runcount - spawned
		}
		for i := 0; i < batch; i++ {
			scenario_index := spawned + i
			wg.Add(1)
			go func() {
				defer wg.Done()
				SIPExerRunScenario(tplstr, scenario_index)
			}()
		}
		spawned += batch
		if b < nbatches-1 {
			time.Sleep(time.Duration(cliops.runbatchinterval) * time.Millisecond)
		}
	}
	wg.Wait()
	return SIPExerRetOK
}

type SIPExerExitResult struct {
	Schema       string          `json:"schema"`
	Version      string          `json:"version"`
	Outcome      string          `json:"outcome"`
	InternalCode int             `json:"internalCode"`
	ExitCode     int             `json:"exitCode"`
	NagiosCode   int             `json:"nagiosCode"`
	SIPStatus    int             `json:"sipStatus"`
	TLS          *SIPExerTLSInfo `json:"tls,omitempty"`
	RTP          *SIPExerRTPInfo `json:"rtp,omitempty"`
}

type SIPExerTLSCertificateInfo struct {
	Subject      string   `json:"subject"`
	Issuer       string   `json:"issuer"`
	SerialNumber string   `json:"serialNumber"`
	NotBefore    string   `json:"notBefore"`
	NotAfter     string   `json:"notAfter"`
	DNSNames     []string `json:"dnsNames,omitempty"`
}

type SIPExerTLSInfo struct {
	Version            string                     `json:"version"`
	CipherSuite        string                     `json:"cipherSuite"`
	ServerName         string                     `json:"serverName,omitempty"`
	NegotiatedProtocol string                     `json:"negotiatedProtocol,omitempty"`
	Verified           bool                       `json:"verified"`
	PeerCertificate    *SIPExerTLSCertificateInfo `json:"peerCertificate,omitempty"`
}

var sipexerLastSIPStatus atomic.Int64
var sipexerLastTLSInfo atomic.Pointer[SIPExerTLSInfo]

func SIPExerRecordSIPStatus(status int) {
	if status >= 100 && status <= 699 {
		sipexerLastSIPStatus.Store(int64(status))
	}
}

func SIPExerResetSIPStatus() {
	sipexerLastSIPStatus.Store(0)
}

func SIPExerTLSVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func SIPExerRecordTLSInfo(state tls.ConnectionState) {
	info := &SIPExerTLSInfo{
		Version:            SIPExerTLSVersionName(state.Version),
		CipherSuite:        tls.CipherSuiteName(state.CipherSuite),
		ServerName:         state.ServerName,
		NegotiatedProtocol: state.NegotiatedProtocol,
		Verified:           len(state.VerifiedChains) > 0,
	}
	if len(state.PeerCertificates) > 0 && state.PeerCertificates[0] != nil {
		cert := state.PeerCertificates[0]
		serialNumber := ""
		if cert.SerialNumber != nil {
			serialNumber = cert.SerialNumber.String()
		}
		info.PeerCertificate = &SIPExerTLSCertificateInfo{
			Subject:      cert.Subject.String(),
			Issuer:       cert.Issuer.String(),
			SerialNumber: serialNumber,
			NotBefore:    cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:     cert.NotAfter.UTC().Format(time.RFC3339),
			DNSNames:     append([]string(nil), cert.DNSNames...),
		}
	}
	sipexerLastTLSInfo.Store(info)
}

func SIPExerResetTLSInfo() {
	sipexerLastTLSInfo.Store(nil)
}

func SIPExerNagiosExitCode(ret int) int {
	if ret == SIPExerRetOK || ret == SIPExerRetDone || (ret >= 200 && ret <= 299) {
		return 0
	}
	if ret >= 400 && ret <= 499 {
		return 1
	}
	return 3
}

func SIPExerBuildExitResult(ret int, exitCode int, sipStatus int) SIPExerExitResult {
	outcome := "error"
	if ret == SIPExerRetOK {
		outcome = "ok"
	} else if ret == SIPExerRetDone {
		outcome = "done"
	} else if ret >= 100 && ret <= 699 {
		outcome = "sip-response"
		if sipStatus == 0 {
			sipStatus = ret
		}
	}

	result := SIPExerExitResult{
		Schema:       "sipexer.exit.v1",
		Version:      sipexerVersion,
		Outcome:      outcome,
		InternalCode: ret,
		ExitCode:     exitCode,
		NagiosCode:   SIPExerNagiosExitCode(ret),
		SIPStatus:    sipStatus,
	}

	return result
}

func SIPExerWriteResultFile(path string, result SIPExerExitResult) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0644)
}

func SIPExerExit(ret int) {
	var nret int

	nret = ret

	if cliops.nagios {
		nret = SIPExerNagiosExitCode(ret)
	}
	if ret != nret {
		SIPExerPrintf(SIPExerLogDebug, "initial return code: %d\n\n", ret)
	}
	SIPExerPrintf(SIPExerLogDebug, "return code: %d\n\n", nret)
	if cliops.resultfile != "" {
		result := SIPExerBuildExitResult(ret, nret, int(sipexerLastSIPStatus.Load()))
		if cliops.rftlsinfo {
			result.TLS = sipexerLastTLSInfo.Load()
		}
		result.RTP = sipexerLastRTPInfo.Load()
		if err := SIPExerWriteResultFile(cliops.resultfile, result); err != nil {
			fmt.Fprintf(os.Stderr, "failed to write result file %q: %v\n", cliops.resultfile, err)
		}
	}

	os.Exit(nret)
}

// return UUID encoded with Base64URL, replacing 9 with 99, - with 90, _ with 91
func SIPExerGetUUIDB64R() string {
	uuidVal := uuid.New()
	escapeX := strings.NewReplacer("9", "99", "-", "90", "_", "91")
	return escapeX.Replace(base64.RawURLEncoding.EncodeToString(uuidVal[:]))
}

func SIPExerMakeCallID(prefix string) string {
	callID := uuid.New().String()
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return callID
	}
	return prefix + callID
}

func SIPExerTargetProtoSupported(protoId int) bool {
	return protoId == sgsip.ProtoUDP ||
		protoId == sgsip.ProtoTCP ||
		protoId == sgsip.ProtoTLS ||
		protoId == sgsip.ProtoWS ||
		protoId == sgsip.ProtoWSS
}

func SIPExerResolveUA2Target(defaultTarget sgsip.SGSIPSocketAddress, defaultWSURL *url.URL, target string) (sgsip.SGSIPSocketAddress, *url.URL, int) {
	target = strings.TrimSpace(target)
	if len(target) == 0 {
		return defaultTarget, defaultWSURL, SIPExerRetOK
	}

	wsTarget := target
	if strings.HasPrefix(wsTarget, "wss:") && !strings.HasPrefix(wsTarget, "wss://") {
		wsTarget = "wss://" + strings.TrimPrefix(wsTarget, "wss:")
	} else if strings.HasPrefix(wsTarget, "ws:") && !strings.HasPrefix(wsTarget, "ws://") {
		wsTarget = "ws://" + strings.TrimPrefix(wsTarget, "ws:")
	}

	var wsURL *url.URL
	parseTarget := target
	if strings.HasPrefix(wsTarget, "wss://") || strings.HasPrefix(wsTarget, "ws://") {
		var err error
		wsURL, err = url.Parse(wsTarget)
		if err != nil || len(wsURL.Host) == 0 {
			return sgsip.SGSIPSocketAddress{}, nil, SIPExerErrWSURLFormat
		}
		if strings.HasPrefix(wsTarget, "wss://") {
			parseTarget = "wss:" + wsURL.Host
		} else {
			parseTarget = "ws:" + wsURL.Host
		}
	}

	dstSockAddr := sgsip.SGSIPSocketAddress{}
	if sgsip.SGSIPParseSocketAddress(parseTarget, &dstSockAddr) != sgsip.SGSIPRetOK {
		dstURI := sgsip.SGSIPURI{}
		if sgsip.SGSIPParseURI(parseTarget, &dstURI) != sgsip.SGSIPRetOK {
			return sgsip.SGSIPSocketAddress{}, nil, SIPExerErrDestinationFormat
		}
		sgsip.SGSIPURIToSocketAddress(&dstURI, &dstSockAddr)
	}
	if !SIPExerTargetProtoSupported(dstSockAddr.ProtoId) {
		return sgsip.SGSIPSocketAddress{}, nil, SIPExerErrProtocolUnsuported
	}
	return dstSockAddr, wsURL, SIPExerRetOK
}

func SIPExerRunSend(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, tplstr string, tplfields map[string]any) int {
	tchan := make(chan int, 1)
	if dstSockAddr.ProtoId == sgsip.ProtoTCP {
		go SIPExerSendTCP(dstSockAddr, tplstr, tplfields, tchan)
	} else if dstSockAddr.ProtoId == sgsip.ProtoTLS {
		go SIPExerSendTLS(dstSockAddr, tplstr, tplfields, tchan)
	} else if dstSockAddr.ProtoId == sgsip.ProtoWSS || dstSockAddr.ProtoId == sgsip.ProtoWS {
		go SIPExerSendWSX(dstSockAddr, wsurlp, tplstr, tplfields, tchan)
	} else {
		go SIPExerSendUDP(dstSockAddr, tplstr, tplfields, tchan)
	}
	tret := <-tchan
	close(tchan)
	return tret
}

func SIPExerRunRegisterFirst(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, tplstr string, baseTplFields map[string]any) int {
	fuser, _ := baseTplFields["fuser"].(string)
	if len(strings.TrimSpace(fuser)) == 0 {
		SIPExerPrintf(SIPExerLogError, "register-first mode requires 'fuser' to be set\n")
		return SIPExerErrTemplateData
	}

	reqMethod := strings.ToUpper(strings.TrimSpace(fmt.Sprint(baseTplFields["method"])))
	if len(reqMethod) == 0 {
		reqMethod = strings.ToUpper(strings.TrimSpace(cliops.method))
	}
	if len(reqMethod) == 0 {
		SIPExerPrintf(SIPExerLogError, "register-first mode requires a non-REGISTER request method\n")
		return SIPExerRetErr
	}
	if reqMethod == "REGISTER" {
		return SIPExerRunSend(dstSockAddr, wsurlp, tplstr, baseTplFields)
	}

	svRegister := cliops.register
	svInvite := cliops.invite
	svMessage := cliops.message
	svMethod := cliops.method
	svSessionWait := cliops.sessionwait
	defer func() {
		cliops.register = svRegister
		cliops.invite = svInvite
		cliops.message = svMessage
		cliops.method = svMethod
		cliops.sessionwait = svSessionWait
	}()

	var seDlg *SIPExerDialog
	if dstSockAddr.ProtoId == sgsip.ProtoUDP ||
		dstSockAddr.ProtoId == sgsip.ProtoTCP ||
		dstSockAddr.ProtoId == sgsip.ProtoTLS ||
		dstSockAddr.ProtoId == sgsip.ProtoWS ||
		dstSockAddr.ProtoId == sgsip.ProtoWSS {
		seDlg = &SIPExerDialog{}
		ret := SIPExerInitDialog(dstSockAddr, wsurlp, seDlg)
		if ret != SIPExerRetOK {
			return ret
		}
		defer SIPExerDialogCloseConn(seDlg)
	}

	regFields := SIPExerCloneTplFields(baseTplFields)
	regFields["method"] = "REGISTER"
	var registrarURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&dstSockAddr, "", 0, &registrarURI)
	regFields["ruri"] = registrarURI.Val
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(regFields)
	}
	cliops.register = true
	// no INVITE or MESSAGE default body for the REGISTER stage
	cliops.invite = false
	cliops.message = false
	cliops.method = "REGISTER"
	cliops.sessionwait = 0
	SIPExerPrintf(SIPExerLogInfo, "register-first stage: REGISTER\n")
	ret := SIPExerRetErr
	if seDlg != nil {
		SIPExerDialogResetForRequest(seDlg)
		ret = SIPExerDialogLoop(tplstr, regFields, seDlg)
	} else {
		ret = SIPExerRunSend(dstSockAddr, wsurlp, tplstr, regFields)
	}
	if ret < 200 || ret >= 300 {
		return ret
	}

	reqFields := SIPExerCloneTplFields(baseTplFields)
	reqFields["method"] = reqMethod
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(reqFields)
	}
	cliops.register = false
	cliops.invite = svInvite
	cliops.message = svMessage
	cliops.method = reqMethod
	cliops.sessionwait = svSessionWait
	SIPExerPrintf(SIPExerLogInfo, "register-first stage: %s\n", reqMethod)
	if seDlg != nil {
		SIPExerDialogResetForRequest(seDlg)
		return SIPExerDialogLoop(tplstr, reqFields, seDlg)
	}
	return SIPExerRunSend(dstSockAddr, wsurlp, tplstr, reqFields)
}

func SIPExerCloneTplFields(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func SIPExerEnsureViaAlias(tplfields map[string]any) {
	vparams := strings.TrimSpace(fmt.Sprint(tplfields["viaparams"]))
	if len(vparams) == 0 || vparams == "<nil>" {
		tplfields["viaparams"] = "alias"
		return
	}
	parts := strings.Split(vparams, ";")
	for _, p := range parts {
		if strings.EqualFold(strings.TrimSpace(p), "alias") {
			return
		}
	}
	tplfields["viaparams"] = vparams + ";alias"
}

func SIPExerNormalizeDigestAlg(alg string) string {
	a := strings.ToLower(strings.TrimSpace(alg))
	if strings.HasSuffix(a, "-sess") {
		a = strings.TrimSuffix(a, "-sess")
	}
	return a
}

func SIPExerDigestAlgorithmRank(alg string) int {
	switch SIPExerNormalizeDigestAlg(alg) {
	case "sha-512-256":
		return 50
	case "sha-256":
		return 40
	case "md5":
		return 10
	default:
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(alg)), "akav1-") {
			return 60
		}
		return 0
	}
}

func SIPExerSelectDigestAuthParams(sipRes *sgsip.SGSIPMessage, hname string, mode string) map[string]string {
	challenges := make([]map[string]string, 0, 4)
	for _, h := range sipRes.Headers {
		if !strings.EqualFold(h.Name, hname) {
			continue
		}
		params := sgsip.SGSIPHeaderParseDigestAuthBody(h.Body)
		if params != nil {
			challenges = append(challenges, params)
		}
	}
	if len(challenges) == 0 {
		return nil
	}

	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "first":
		return challenges[0]
	case "last":
		return challenges[len(challenges)-1]
	case "strong":
		bestIdx := 0
		bestRank := SIPExerDigestAlgorithmRank(challenges[0]["algorithm"])
		for i := 1; i < len(challenges); i++ {
			r := SIPExerDigestAlgorithmRank(challenges[i]["algorithm"])
			if r > bestRank {
				bestRank = r
				bestIdx = i
			}
		}
		return challenges[bestIdx]
	default:
		want := SIPExerNormalizeDigestAlg(mode)
		for _, p := range challenges {
			if SIPExerNormalizeDigestAlg(p["algorithm"]) == want {
				return p
			}
		}
		return nil
	}
}

type SIPExerRuntimeState struct {
	cli              CLIOptions
	paramFields      paramFieldsType
	paramFieldsUnset paramFieldsUnsetType
	iVarMap          iVarMapType
	templateBodyVal  string
}

func SIPExerRuntimeCapture() SIPExerRuntimeState {
	pf := make(paramFieldsType, len(paramFields))
	for k, v := range paramFields {
		pf[k] = v
	}
	pfu := make(paramFieldsUnsetType, len(paramFieldsUnset))
	for k, v := range paramFieldsUnset {
		pfu[k] = v
	}
	iv := make(iVarMapType, len(iVarMap))
	for k, v := range iVarMap {
		iv[k] = v
	}
	return SIPExerRuntimeState{
		cli:              cliops,
		paramFields:      pf,
		paramFieldsUnset: pfu,
		iVarMap:          iv,
		templateBodyVal:  templateBody,
	}
}

func SIPExerRuntimeApply(st SIPExerRuntimeState) {
	cliops = st.cli
	paramFields = make(paramFieldsType, len(st.paramFields))
	for k, v := range st.paramFields {
		paramFields[k] = v
	}
	paramFieldsUnset = make(paramFieldsUnsetType, len(st.paramFieldsUnset))
	for k, v := range st.paramFieldsUnset {
		paramFieldsUnset[k] = v
	}
	iVarMap = make(iVarMapType, len(st.iVarMap))
	for k, v := range st.iVarMap {
		iVarMap[k] = v
	}
	templateBody = st.templateBodyVal
}

// SIPExerAuthCredential is one 'user,password[,target]' row loaded from --auth-csv file
type SIPExerAuthCredential struct {
	User     string
	Password string
	Target   string
}

// authCredentials holds all rows loaded from --auth-csv file
var authCredentials []SIPExerAuthCredential

// SIPExerLoadAuthCSV loads the --auth-csv file into authCredentials
func SIPExerLoadAuthCSV() int {
	if len(cliops.authcsv) == 0 {
		return SIPExerRetOK
	}
	f, err := os.Open(cliops.authcsv)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "failed to open auth csv file %s: %v\n", cliops.authcsv, err)
		return SIPExerErrAuthCSVRead
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.Comment = '#'
	r.TrimLeadingSpace = true
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "failed to parse auth csv file %s: %v\n", cliops.authcsv, err)
		return SIPExerErrAuthCSVFormat
	}
	for i, rec := range records {
		if len(rec) < 2 {
			SIPExerPrintf(SIPExerLogError, "auth csv %s line %d: expected 'user,password[,target]', got %d field(s)\n",
				cliops.authcsv, i+1, len(rec))
			return SIPExerErrAuthCSVFormat
		}
		user := strings.TrimSpace(rec[0])
		if len(user) == 0 {
			continue
		}

		// csv row target is optional
		var target string
		if len(rec) >= 3 {
			target = strings.TrimSpace(rec[2])
		}

		authCredentials = append(authCredentials, SIPExerAuthCredential{
			User:     user,
			Password: rec[1],
			Target:   target,
		})
	}
	if len(authCredentials) == 0 {
		SIPExerPrintf(SIPExerLogError, "auth csv file %s has no usable 'user,password' rows\n", cliops.authcsv)
		return SIPExerErrAuthCSVFormat
	}
	SIPExerPrintf(SIPExerLogInfo, "loaded %d credential(s) from auth csv %s\n", len(authCredentials), cliops.authcsv)
	return SIPExerRetOK
}

func SIPExerLoadTemplates() (string, error) {
	tplstr := ""
	if len(cliops.template) > 0 {
		tpldata, err := os.ReadFile(cliops.template)
		if err != nil {
			return "", err
		}
		tplstr = string(tpldata)
	} else if len(templateDefaultText) > 0 {
		tplstr = templateDefaultText
	} else {
		return "", fmt.Errorf("missing data template file")
	}
	templateBody = ""
	if len(cliops.templatebody) > 0 {
		tpldata, err := os.ReadFile(cliops.templatebody)
		if err != nil {
			return "", err
		}
		templateBody = string(tpldata)
	}
	return tplstr, nil
}

func SIPExerRunCallSelf(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, tplstr string, baseTplFields map[string]any) int {
	fuser, _ := baseTplFields["fuser"].(string)
	if len(strings.TrimSpace(fuser)) == 0 {
		SIPExerPrintf(SIPExerLogError, "self-call mode requires 'fuser' to be set\n")
		return SIPExerErrTemplateData
	}
	if cliops.ringtime < 0 {
		SIPExerPrintf(SIPExerLogError, "invalid ring-time value: %d\n", cliops.ringtime)
		return SIPExerRetErr
	}
	if cliops.callduration < 0 {
		SIPExerPrintf(SIPExerLogError, "invalid call-duration value: %d\n", cliops.callduration)
		return SIPExerRetErr
	}

	svRegister := cliops.register
	svInvite := cliops.invite
	svMethod := cliops.method
	svSessionWait := cliops.sessionwait
	defer func() {
		cliops.register = svRegister
		cliops.invite = svInvite
		cliops.method = svMethod
		cliops.sessionwait = svSessionWait
	}()

	cliops.sessionwait = 0

	var seDlg *SIPExerDialog
	if dstSockAddr.ProtoId == sgsip.ProtoUDP ||
		dstSockAddr.ProtoId == sgsip.ProtoTCP ||
		dstSockAddr.ProtoId == sgsip.ProtoTLS ||
		dstSockAddr.ProtoId == sgsip.ProtoWS ||
		dstSockAddr.ProtoId == sgsip.ProtoWSS {
		seDlg = &SIPExerDialog{}
		ret := SIPExerInitDialog(dstSockAddr, wsurlp, seDlg)
		if ret != SIPExerRetOK {
			return ret
		}
		defer SIPExerDialogCloseConn(seDlg)
	}

	regFields := SIPExerCloneTplFields(baseTplFields)
	regFields["method"] = "REGISTER"
	var registrarURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&dstSockAddr, "", 0, &registrarURI)
	regFields["ruri"] = registrarURI.Val
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(regFields)
	}
	cliops.register = true
	cliops.invite = false
	cliops.method = "REGISTER"
	SIPExerPrintf(SIPExerLogInfo, "self-call stage: REGISTER\n")
	ret := SIPExerRetErr
	if seDlg != nil {
		SIPExerDialogResetForRequest(seDlg)
		ret = SIPExerDialogLoop(tplstr, regFields, seDlg)
	} else {
		ret = SIPExerRunSend(dstSockAddr, wsurlp, tplstr, regFields)
	}
	if ret < 200 || ret >= 300 {
		return ret
	}

	invFields := SIPExerCloneTplFields(baseTplFields)
	invFields["method"] = "INVITE"
	invFields["callid"] = SIPExerMakeCallID(cliops.callidprefix)
	invFields["cseqnum"] = strconv.Itoa(1 + mathrand.Intn(999999))
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(invFields)
	}
	invFields["tuser"] = fuser
	var selfURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&dstSockAddr, fuser, 0, &selfURI)
	invFields["ruri"] = selfURI.Val
	cliops.register = false
	cliops.invite = true
	cliops.method = "INVITE"
	SIPExerPrintf(SIPExerLogInfo, "self-call stage: INVITE self user '%s'\n", fuser)
	if seDlg != nil {
		SIPExerDialogResetForRequest(seDlg)
		return SIPExerDialogLoop(tplstr, invFields, seDlg)
	}
	return SIPExerRunSend(dstSockAddr, wsurlp, tplstr, invFields)
}

func SIPExerBuildCallUsersResponse(seDlg *SIPExerDialog, sipReq *sgsip.SGSIPMessage, u2fuser string, code string, reason string, contact bool) (string, int) {
	rsp := ""
	if sgsip.SGSIPMessageToResponseString(sipReq, code, reason, &rsp) != sgsip.SGSIPRetOK {
		return "", SIPExerErrSIPMessageToString
	}
	if !contact {
		return rsp, SIPExerRetOK
	}

	rmsg := sgsip.SGSIPMessage{}
	if sgsip.SGSIPParseMessage(rsp, &rmsg) != sgsip.SGSIPRetOK {
		return "", SIPExerErrSIPMessageFormat
	}
	uuri := sgsip.SGSIPURI{}
	sa := sgsip.SGSIPSocketAddress{}
	if sgsip.SGSIPParseSocketAddress(seDlg.LocalAddr, &sa) != sgsip.SGSIPRetOK {
		sa.Addr = "127.0.0.1"
		sa.Port = "5060"
		sa.PortNo = 5060
	}
	sa.Proto = seDlg.Proto
	sa.ProtoId = seDlg.ProtoId
	sgsip.SGSocketAddressToSIPURI(&sa, u2fuser, 1, &uuri)
	sgsip.SGSIPMessageHeaderSet(&rmsg, "Contact", "<"+uuri.Val+">")
	if sgsip.SGSIPMessageToString(&rmsg, &rsp) != sgsip.SGSIPRetOK {
		return "", SIPExerErrSIPMessageToString
	}
	return rsp, SIPExerRetOK
}

func SIPExerRunCallUsersCallee(seDlg *SIPExerDialog, u2fuser string, ringtime int, callduration int, done chan int) {
	retErr := SIPExerRetErr
	defer func() {
		done <- retErr
	}()

	state := "wait-invite"
	for {
		readTimeout := cliops.timeout
		if state == "wait-bye" {
			readTimeout += callduration
		}
		if SIPExerSetReadTimeoutValue(seDlg, readTimeout) != SIPExerRetOK {
			SIPExerPrintf(SIPExerLogError, "call-users callee failed to set read timeout\n")
			return
		}
		seDlg.RecvBuf = make([]byte, cliops.buffersize)
		seDlg.RecvN = 0
		if ret := SIPExerDialogReadBytes(seDlg); ret != SIPExerRetOK {
			SIPExerPrintf(SIPExerLogError, "call-users callee read error: %d\n", ret)
			return
		}
		msg := sgsip.SGSIPMessage{}
		if sgsip.SGSIPParseMessage(string(seDlg.RecvBuf[:seDlg.RecvN]), &msg) != sgsip.SGSIPRetOK {
			continue
		}
		if msg.FLine.MType != sgsip.FLineRequest {
			continue
		}
		sendResponse := func(code string, reason string, contact bool) bool {
			rsp, ret := SIPExerBuildCallUsersResponse(seDlg, &msg, u2fuser, code, reason, contact)
			if ret != SIPExerRetOK {
				return false
			}
			SIPExerSetWriteTimeout(seDlg)
			return SIPExerSendBytes(seDlg, []byte(rsp)) == SIPExerRetOK
		}
		if msg.FLine.MethodId == sgsip.SIPMethodINVITE && state == "wait-invite" {
			for _, item := range []struct {
				code   string
				reason string
			}{
				{code: "100", reason: "Trying"},
				{code: "180", reason: "Ringing"},
			} {
				if !sendResponse(item.code, item.reason, false) {
					return
				}
			}
			if ringtime > 0 {
				time.Sleep(time.Millisecond * time.Duration(ringtime))
			}
			if !sendResponse("200", "OK", true) {
				return
			}
			state = "wait-ack"
			continue
		}
		if msg.FLine.MethodId == sgsip.SIPMethodACK && state == "wait-ack" {
			state = "wait-bye"
			continue
		}
		if msg.FLine.MethodId == sgsip.SIPMethodBYE && state == "wait-bye" {
			if !sendResponse("200", "OK", false) {
				return
			}
			retErr = SIPExerRetOK
			return
		}
	}
}

func SIPExerRunCallUsers(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, tplstr string, baseTplFields map[string]any) int {
	if len(strings.TrimSpace(cliops.u2fuser)) == 0 {
		SIPExerPrintf(SIPExerLogError, "call-users mode requires --ua2-fuser\n")
		return SIPExerRetErr
	}
	if len(strings.TrimSpace(cliops.u2localaddress)) == 0 {
		SIPExerPrintf(SIPExerLogError, "call-users mode requires --ua2-local-address\n")
		return SIPExerRetErr
	}
	if len(strings.TrimSpace(cliops.fuser)) == 0 {
		SIPExerPrintf(SIPExerLogError, "call-users mode requires first user --fuser\n")
		return SIPExerRetErr
	}
	if len(strings.TrimSpace(cliops.localaddress)) == 0 {
		SIPExerPrintf(SIPExerLogError, "call-users mode requires first user --laddr\n")
		return SIPExerRetErr
	}
	if !SIPExerTargetProtoSupported(dstSockAddr.ProtoId) {
		SIPExerPrintf(SIPExerLogError, "call-users mode does not support target protocol %s\n", dstSockAddr.Proto)
		return SIPExerErrProtocolUnsuported
	}
	u2DstSockAddr, u2WSURL, ret := SIPExerResolveUA2Target(dstSockAddr, wsurlp, cliops.u2target)
	if ret != SIPExerRetOK {
		SIPExerPrintf(SIPExerLogError, "invalid second user target: %s\n", cliops.u2target)
		return ret
	}

	primary := SIPExerRuntimeCapture()
	u2 := SIPExerRuntimeCapture()
	u2.cli.fuser = cliops.u2fuser
	if len(cliops.u2fdomain) > 0 {
		u2.cli.fdomain = cliops.u2fdomain
	}
	u2.cli.localaddress = cliops.u2localaddress
	if len(cliops.u2template) > 0 {
		u2.cli.template = cliops.u2template
	}
	if len(cliops.u2templatebody) > 0 {
		u2.cli.templatebody = cliops.u2templatebody
	}
	if len(cliops.u2fields) > 0 {
		u2.cli.fields = cliops.u2fields
	}
	if len(cliops.u2authuser) > 0 {
		u2.cli.authuser = cliops.u2authuser
	}
	if len(cliops.u2authapassword) > 0 {
		u2.cli.authapassword = cliops.u2authapassword
	}
	u2.cli.ha1 = cliops.u2ha1
	if len(cliops.u2akauser) > 0 {
		u2.cli.akauser = cliops.u2akauser
	}
	if len(cliops.u2akakey) > 0 {
		u2.cli.akakey = cliops.u2akakey
	}
	if len(cliops.u2akaop) > 0 {
		u2.cli.akaop = cliops.u2akaop
	}
	if len(cliops.u2akaopc) > 0 {
		u2.cli.akaopc = cliops.u2akaopc
	}
	if len(cliops.u2akaamf) > 0 {
		u2.cli.akaamf = cliops.u2akaamf
	}
	u2.paramFields = make(paramFieldsType, len(primary.paramFields)+len(paramFieldsU2))
	for k, v := range primary.paramFields {
		u2.paramFields[k] = v
	}
	for k, v := range paramFieldsU2 {
		u2.paramFields[k] = v
	}
	u2.paramFieldsUnset = make(paramFieldsUnsetType, len(primary.paramFieldsUnset)+len(paramFieldsUnsetU2))
	for k, v := range primary.paramFieldsUnset {
		u2.paramFieldsUnset[k] = v
	}
	for k, v := range paramFieldsUnsetU2 {
		u2.paramFieldsUnset[k] = v
	}

	SIPExerRuntimeApply(u2)
	u2Tpl, terr := SIPExerLoadTemplates()
	if terr != nil {
		SIPExerRuntimeApply(primary)
		SIPExerPrintf(SIPExerLogError, "u2 template loading failed: %v\n", terr)
		return SIPExerErrTemplateRead
	}
	u2Fields := make(map[string]any)
	SIPExerPrepareTemplateFields(u2Fields)
	var u2RegistrarURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&u2DstSockAddr, "", 0, &u2RegistrarURI)
	u2Fields["ruri"] = u2RegistrarURI.Val
	u2Fields["method"] = "REGISTER"
	if u2DstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(u2Fields)
	}
	u2.cli.register = true
	u2.cli.invite = false
	u2.cli.method = "REGISTER"
	SIPExerRuntimeApply(u2)
	u2Dlg := &SIPExerDialog{}
	ret = SIPExerInitDialog(u2DstSockAddr, u2WSURL, u2Dlg)
	if ret != SIPExerRetOK {
		SIPExerRuntimeApply(primary)
		return ret
	}
	defer SIPExerDialogCloseConn(u2Dlg)
	SIPExerDialogResetForRequest(u2Dlg)
	ret = SIPExerDialogLoop(u2Tpl, u2Fields, u2Dlg)
	SIPExerRuntimeApply(primary)
	if ret < 200 || ret >= 300 {
		return ret
	}

	doneU2 := make(chan int, 1)
	go SIPExerRunCallUsersCallee(u2Dlg, cliops.u2fuser, cliops.ringtime, cliops.callduration, doneU2)

	primaryDlg := &SIPExerDialog{}
	ret = SIPExerInitDialog(dstSockAddr, wsurlp, primaryDlg)
	if ret != SIPExerRetOK {
		return ret
	}
	defer SIPExerDialogCloseConn(primaryDlg)

	svRegister := cliops.register
	svInvite := cliops.invite
	svMethod := cliops.method
	svSessionWait := cliops.sessionwait
	defer func() {
		cliops.register = svRegister
		cliops.invite = svInvite
		cliops.method = svMethod
		cliops.sessionwait = svSessionWait
	}()

	regFields := SIPExerCloneTplFields(baseTplFields)
	regFields["method"] = "REGISTER"
	var registrarURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&dstSockAddr, "", 0, &registrarURI)
	regFields["ruri"] = registrarURI.Val
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(regFields)
	}
	cliops.register = true
	cliops.invite = false
	cliops.method = "REGISTER"
	SIPExerDialogResetForRequest(primaryDlg)
	ret = SIPExerDialogLoop(tplstr, regFields, primaryDlg)
	if ret < 200 || ret >= 300 {
		return ret
	}

	invFields := SIPExerCloneTplFields(baseTplFields)
	invFields["method"] = "INVITE"
	invFields["callid"] = SIPExerMakeCallID(cliops.callidprefix)
	invFields["cseqnum"] = strconv.Itoa(1 + mathrand.Intn(999999))
	if dstSockAddr.ProtoId != sgsip.ProtoUDP {
		SIPExerEnsureViaAlias(invFields)
	}
	invFields["tuser"] = cliops.u2fuser
	var dstURI sgsip.SGSIPURI
	sgsip.SGSocketAddressToSIPURI(&dstSockAddr, cliops.u2fuser, 0, &dstURI)
	invFields["ruri"] = dstURI.Val
	cliops.register = false
	cliops.invite = true
	cliops.method = "INVITE"
	cliops.sessionwait = cliops.callduration
	SIPExerDialogResetForRequest(primaryDlg)
	ret = SIPExerDialogLoop(tplstr, invFields, primaryDlg)
	if ret < 200 || ret >= 300 {
		return ret
	}
	select {
	case r := <-doneU2:
		if r != SIPExerRetOK {
			return SIPExerRetErr
		}
	case <-time.After(time.Millisecond * time.Duration(cliops.timeout+cliops.ringtime+cliops.callduration+5000)):
		SIPExerPrintf(SIPExerLogError, "timeout waiting for second user call flow\n")
		return SIPExerRetErr
	}
	return SIPExerRetOK
}

// serialize preparing the fields, the scenarios of run-batch share the int vars
var sipexerFieldsMutex sync.Mutex

func SIPExerPrepareTemplateFields(tplfields map[string]any) int {
	var err error
	var ival int
	var ok bool

	sipexerFieldsMutex.Lock()
	defer sipexerFieldsMutex.Unlock()

	if len(cliops.fields) > 0 {
		fieldsdata, err1 := os.ReadFile(cliops.fields)
		if err1 != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err1)
			SIPExerExit(SIPExerErrFieldsFileRead)
		}
		err = json.Unmarshal(fieldsdata, &tplfields)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			SIPExerExit(SIPExerErrFieldsFileFormat)
		}
	} else if len(templateDefaultJSONFields) > 0 {
		err = json.Unmarshal([]byte(templateDefaultJSONFields), &tplfields)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			SIPExerExit(SIPExerErrFieldsDefaultFormat)
		}
		if !cliops.fieldseval {
			cliops.fieldseval = true
		}
	} else {
		tplfields = templateFields["FIELDS:EMPTY"]
	}
	if cliops.fieldseval {
		for k := range tplfields {
			switch tplfields[k].(type) {
			case string:
				if tplfields[k] == "$uuid" {
					if strings.EqualFold(k, "callid") && strings.TrimSpace(cliops.callidprefix) != "" {
						tplfields[k] = SIPExerMakeCallID(cliops.callidprefix)
					} else {
						tplfields[k] = uuid.New().String()
					}
				} else if tplfields[k] == "$uuidb64u" {
					uuidVal := uuid.New()
					tplfields[k] = base64.RawURLEncoding.EncodeToString(uuidVal[:])
				} else if tplfields[k] == "$uuidb64r" {
					tplfields[k] = SIPExerGetUUIDB64R()
				} else if tplfields[k] == "$randseq" {
					tplfields[k] = strconv.Itoa(1 + mathrand.Intn(999999))
				} else if tplfields[k] == "$datefull" {
					tplfields[k] = time.Now().String()
				} else if tplfields[k] == "$daterfc1123" {
					tplfields[k] = time.Now().Format(time.RFC1123)
				} else if tplfields[k] == "$dateunix" {
					tplfields[k] = time.Now().Format(time.UnixDate)
				} else if tplfields[k] == "$dateansic" {
					tplfields[k] = time.Now().Format(time.ANSIC)
				} else if tplfields[k] == "$timestamp" {
					tplfields[k] = strconv.FormatInt(time.Now().Unix(), 10)
				} else if tplfields[k] == "$timems" {
					tplfields[k] = strconv.FormatInt(time.Now().UnixMilli(), 10)
				} else if tplfields[k] == "$pid" {
					tplfields[k] = strconv.Itoa(os.Getpid())
				} else if tplfields[k] == "$cr" {
					tplfields[k] = "\r"
				} else if tplfields[k] == "$lf" {
					tplfields[k] = "\n"
				} else if tplfields[k] == "$viabranchid" {
					tplfields[k] = "z9hG4bKSG." + uuid.New().String()
				} else if tplfields[k] == "$viabranchidr" {
					tplfields[k] = "z9hG4bKSG." + SIPExerGetUUIDB64R()
				} else {
					sVal := fmt.Sprint(tplfields[k])
					if strings.Index(sVal, "$rand(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[6 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						if len(sArr) == 1 {
							nVal, _ := strconv.Atoi(sArr[0])
							tplfields[k] = strconv.Itoa(mathrand.Intn(nVal))
						} else {
							nValA, _ := strconv.Atoi(sArr[0])
							nValB, _ := strconv.Atoi(sArr[1])
							tplfields[k] = strconv.Itoa(nValA + mathrand.Intn(nValB-nValA))
						}
					} else if strings.Index(sVal, "$randstr(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[9 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						if len(sArr) == 1 {
							nVal, _ := strconv.Atoi(sArr[0])
							tplfields[k] = SIPExerRandAlphaString(nVal)
						} else {
							nValA, _ := strconv.Atoi(sArr[0])
							nValB, _ := strconv.Atoi(sArr[1])
							tplfields[k] = SIPExerRandAlphaString(nValA + mathrand.Intn(nValB-nValA))
						}
					} else if strings.Index(sVal, "$randan(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[9 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						if len(sArr) == 1 {
							nVal, _ := strconv.Atoi(sArr[0])
							tplfields[k] = SIPExerRandAlphaNumString(nVal)
						} else {
							nValA, _ := strconv.Atoi(sArr[0])
							nValB, _ := strconv.Atoi(sArr[1])
							tplfields[k] = SIPExerRandAlphaNumString(nValA + mathrand.Intn(nValB-nValA))
						}
					} else if strings.Index(sVal, "$randnum(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[9 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						if len(sArr) == 1 {
							nVal, _ := strconv.Atoi(sArr[0])
							tplfields[k] = SIPExerRandNumString(nVal)
						} else {
							nValA, _ := strconv.Atoi(sArr[0])
							nValB, _ := strconv.Atoi(sArr[1])
							tplfields[k] = SIPExerRandNumString(nValA + mathrand.Intn(nValB-nValA))
						}
					} else if strings.Index(sVal, "$randhex(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[9 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						if len(sArr) == 1 {
							nVal, _ := strconv.Atoi(sArr[0])
							tplfields[k] = SIPExerRandHexString(nVal)
						} else {
							nValA, _ := strconv.Atoi(sArr[0])
							nValB, _ := strconv.Atoi(sArr[1])
							tplfields[k] = SIPExerRandHexString(nValA + mathrand.Intn(nValB-nValA))
						}
					} else if strings.Index(sVal, "$env(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						eVal, ok := os.LookupEnv(sVal[5 : len(sVal)-1])
						if ok {
							tplfields[k] = eVal
						}
					} else if strings.Index(sVal, "$add(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							eVal = 0
						}
						aVal := 1
						if len(sArr) == 2 {
							aVal, _ = strconv.Atoi(sArr[1])
						}
						eVal += aVal
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					} else if strings.Index(sVal, "$sub(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							eVal = 0
						}
						aVal := 1
						if len(sArr) == 2 {
							aVal, _ = strconv.Atoi(sArr[1])
						}
						eVal -= aVal
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					} else if strings.Index(sVal, "$inc(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							if len(sArr) == 1 {
								eVal = 0
							} else {
								eVal, _ = strconv.Atoi(sArr[1])
							}
						}
						eVal++
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					} else if strings.Index(sVal, "$dec(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							if len(sArr) == 1 {
								eVal = 1000000
							} else {
								eVal, _ = strconv.Atoi(sArr[1])
							}
						}
						eVal--
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					} else if strings.Index(sVal, "$mul(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							eVal = 1
						}
						aVal := 1
						if len(sArr) == 2 {
							aVal, _ = strconv.Atoi(sArr[1])
						}
						eVal *= aVal
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					} else if strings.Index(sVal, "$div(") == 0 && strings.LastIndex(sVal, ")") == len(sVal)-1 {
						sVal = sVal[5 : len(sVal)-1]
						sArr := strings.Split(sVal, ",")
						eVal, ok := iVarMap[sArr[0]]
						if !ok {
							eVal = 1
						}
						aVal := 1
						if len(sArr) == 2 {
							aVal, _ = strconv.Atoi(sArr[1])
							if aVal == 0 {
								aVal = 1
							}
						}
						eVal /= aVal
						iVarMap[sArr[0]] = eVal
						tplfields[k] = strconv.Itoa(eVal)
					}
				}
			}
		}
	}
	if len(paramFields) > 0 {
		for k := range paramFields {
			if k == "rport" {
				if strings.Trim(paramFields[k], " \t\r\n") == cliops.noval {
					tplfields[k] = ""
				}
			} else if k == "date" {
				if strings.Trim(paramFields[k], " \t\r\n") == cliops.noval {
					delete(tplfields, "date")
				}
			} else {
				tplfields[k] = paramFields[k]
			}
		}
	}

	if cliops.register {
		tplfields["method"] = "REGISTER"
	} else if cliops.message {
		tplfields["method"] = "MESSAGE"
	} else if cliops.options {
		tplfields["method"] = "OPTIONS"
	} else if cliops.invite {
		tplfields["method"] = "INVITE"
	} else if cliops.info {
		tplfields["method"] = "INFO"
	} else if cliops.subscribesession {
		tplfields["method"] = "SUBSCRIBE"
	} else if cliops.subscribe {
		tplfields["method"] = "SUBSCRIBE"
	} else if cliops.publish {
		tplfields["method"] = "PUBLISH"
	} else if cliops.notify {
		tplfields["method"] = "NOTIFY"
	} else if cliops.cancel {
		tplfields["method"] = "CANCEL"
	} else if cliops.ack {
		tplfields["method"] = "ACK"
	} else if cliops.prack {
		tplfields["method"] = "PRACK"
	} else if cliops.kdmq {
		tplfields["method"] = "KDMQ"
	} else if len(cliops.method) > 0 {
		tplfields["method"] = strings.ToUpper(cliops.method)
	}

	// cli flags updates when sip method is set via field value parameter
	tplMethod := fmt.Sprint(tplfields["method"])
	if !cliops.options && tplMethod == "OPTIONS" {
		cliops.options = true
	} else if !cliops.invite && tplMethod == "INVITE" {
		cliops.invite = true
	} else if !cliops.register && tplMethod == "REGISTER" {
		cliops.register = true
	} else if !cliops.subscribe && tplMethod == "SUBSCRIBE" {
		cliops.subscribe = true
	}

	if len(cliops.expires) > 0 {
		ival, err = strconv.Atoi(cliops.expires)
		if err != nil || ival < 0 {
			SIPExerPrintf(SIPExerLogError, "invalid expires value: %s\n", cliops.expires)
			SIPExerExit(SIPExerErrExpiresValue)
		}
		tplfields["expires"] = cliops.expires
	}
	_, ok = tplfields["contacturi"]
	if !ok {
		if len(cliops.contacturi) > 0 {
			if cliops.contacturi[0:1] == "<" && cliops.contacturi[len(cliops.contacturi)-1:] == ">" {
				tplfields["contacturi"] = cliops.contacturi
			} else {
				tplfields["contacturi"] = "<" + cliops.contacturi + ">"
			}
		}
	}
	if len(cliops.fuser) > 0 {
		tplfields["fuser"] = cliops.fuser
	}
	if len(cliops.tuser) > 0 {
		tplfields["tuser"] = cliops.tuser
	}
	if len(cliops.fdomain) > 0 {
		tplfields["fdomain"] = cliops.fdomain
	}
	if len(cliops.tdomain) > 0 {
		tplfields["tdomain"] = cliops.tdomain
	}
	if len(cliops.fromuri) > 0 {
		if cliops.fromuri[0:1] == "<" {
			tplfields["fromuri"] = cliops.fromuri
		} else {
			tplfields["fromuri"] = "<" + cliops.fromuri + ">"
		}
	}

	if len(cliops.touri) > 0 {
		if cliops.touri[0:1] == "<" {
			tplfields["touri"] = cliops.touri
		} else {
			tplfields["touri"] = "<" + cliops.touri + ">"
		}
	}

	if len(cliops.useragent) > 0 {
		if cliops.useragent != cliops.noval {
			tplfields["useragent"] = cliops.useragent
		}
	} else {
		tplfields["useragent"] = "SIPExer v" + sipexerVersion
	}

	// delete `cliops.noval` fields
	_, ok = tplfields["fuser"]
	if ok && tplfields["fuser"] == cliops.noval {
		delete(tplfields, "fuser")
	}
	_, ok = tplfields["tuser"]
	if ok && tplfields["tuser"] == cliops.noval {
		delete(tplfields, "tuser")
	}
	for k := range paramFieldsUnset {
		if len(strings.TrimSpace(k)) > 0 {
			tplfields[k] = ""
		}
	}

	return 0
}

func SIPExerPrepareMessage(tplstr string, tplfields map[string]any, rProto string, lAddr string, rAddr string, msgVal *sgsip.SGSIPMessage) int {
	var buf bytes.Buffer
	var tpl = template.Must(template.New("wsout").Parse(tplstr))
	var msgrebuild bool = false
	var ok bool = false

	if cliops.raw {
		msgVal.Data = tplstr
		return SIPExerRetOK
	}

	tplfields["proto"] = strings.ToLower(rProto)
	tplfields["protoup"] = strings.ToUpper(rProto)
	tplfields["localaddr"] = lAddr
	colPos := strings.LastIndex(lAddr, ":")
	tplfields["localip"] = lAddr[0:colPos]
	tplfields["localport"] = lAddr[colPos+1:]
	tplfields["targetaddr"] = rAddr
	colPos = strings.LastIndex(rAddr, ":")
	tplfields["targetip"] = rAddr[0:colPos]
	tplfields["targetport"] = rAddr[colPos+1:]
	if sgsip.SGAddrTypeEx(rAddr[0:colPos]) == sgsip.AFIPv6 {
		tplfields["afver"] = "6"
		tplfields["sdpaf"] = "IP6"
	} else {
		tplfields["afver"] = "4"
		tplfields["sdpaf"] = "IP4"
	}
	tplfields["cr"] = "\r"
	tplfields["lf"] = "\n"
	tplfields["tab"] = "\t"

	_, ok = tplfields["viaaddr"]
	if !ok {
		if strings.HasPrefix(lAddr, "wss://") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "wss://")
		} else if strings.HasPrefix(lAddr, "wss:") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "wss:")
		} else if strings.HasPrefix(lAddr, "ws://") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "ws://")
		} else if strings.HasPrefix(lAddr, "ws:") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "ws:")
		} else if strings.HasPrefix(lAddr, "https://") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "https://")
		} else if strings.HasPrefix(lAddr, "http://") {
			tplfields["viaaddr"] = strings.TrimPrefix(lAddr, "http://")
		} else {
			tplfields["viaaddr"] = lAddr
		}
	}
	_, ok = tplfields["viaproto"]
	if !ok {
		tplfields["viaproto"] = strings.ToUpper(rProto)
	}

	if cliops.register && !cliops.registerparty {
		_, ok = tplfields["fname"]
		if ok {
			tplfields["tname"] = tplfields["fname"]
		}
		tplfields["tuser"] = tplfields["fuser"]
		tplfields["tdomain"] = tplfields["fdomain"]
	}

	if cliops.contactbuild {
		tplfields["contacturi"] = "<sip:" + lAddr + ";transport=" + strings.ToLower(rProto) + ">"
	}

	tpl.Execute(&buf, tplfields)

	var smsg string
	smsg = strings.Replace(buf.String(), "$rmeol\n", "", -1)
	if !cliops.nocrlf {
		eohPos := strings.Index(smsg, "\r\n\r\n")
		if eohPos < 0 {
			// replace LF (\n) with CRLF (\r\n) over the headers part
			eohPos = strings.Index(smsg, "\n\n")
			if eohPos < 0 {
				// set proper end of headers
				if smsg[len(smsg)-1:] == "\n" {
					smsg += "\n"
				} else {
					smsg += "\n\n"
				}
				smsg = strings.Replace(smsg, "\n", "\r\n", -1)
			} else {
				if eohPos == len(smsg)-2 {
					smsg = strings.Replace(smsg, "\n", "\r\n", -1)
				} else {
					smsg = strings.Replace(smsg[0:eohPos+2], "\n", "\r\n", -1) + smsg[eohPos+2:]
				}
			}
		}
	}

	if cliops.noparse {
		msgVal.Data = smsg
		return SIPExerRetOK
	}

	if sgsip.SGSIPParseMessage(smsg, msgVal) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to parse sip message\n%+v\n\n", smsg)
		return SIPExerErrSIPMessageFormat
	}

	if len(headerFields) > 0 {
		for _, hdrs := range headerFields {
			var hdrItem sgsip.SGSIPHeader = sgsip.SGSIPHeader{}
			hdrItem.Name = hdrs[0]
			hdrItem.Body = hdrs[1]
			msgVal.Headers = append(msgVal.Headers, hdrItem)
		}
		msgrebuild = true
	}
	if !cliops.nobody {
		if len(cliops.body) > 0 {
			msgVal.Body.Content = cliops.body
		} else if len(templateBody) > 0 {
			var bufBody bytes.Buffer
			var tplBody = template.Must(template.New("wbodyout").Parse(templateBody))
			tplBody.Execute(&bufBody, tplfields)
			msgVal.Body.Content = strings.Replace(bufBody.String(), "$rmeol\n", "", -1)
		} else if cliops.message {
			var bufBody bytes.Buffer
			var tplBody = template.Must(template.New("wbodyout").Parse(templateDefaultMessageBody))
			tplBody.Execute(&bufBody, tplfields)
			msgVal.Body.Content = strings.Replace(bufBody.String(), "$rmeol\n", "", -1)
		} else if cliops.invite {
			var bufBody bytes.Buffer
			var tplBody = template.Must(template.New("wbodyout").Parse(templateDefaultInviteBody))
			tplBody.Execute(&bufBody, tplfields)
			msgVal.Body.Content = strings.Replace(bufBody.String(), "$rmeol\n", "", -1)
			if cliops.lateoffer {
				msgVal.MFlags = msgVal.MFlags | sgsip.SGSIPMFlagLateOffer
			}
		}

		if len(msgVal.Body.Content) > 0 {
			msgVal.Body.ContentLen = len(msgVal.Body.Content)
			if len(cliops.contenttype) > 0 {
				msgVal.Body.ContentType = cliops.contenttype
			} else {
				if cliops.invite {
					msgVal.Body.ContentType = "application/sdp"
				} else {
					msgVal.Body.ContentType = "text/plain"
				}
			}
			msgrebuild = true
		}
	}

	if msgrebuild {
		if sgsip.SGSIPMessageToString(msgVal, &smsg) != sgsip.SGSIPRetOK {
			SIPExerPrintf(SIPExerLogError, "failed to rebuild sip message\n")
			return SIPExerErrSIPMessageToString
		}
	}
	msgVal.Data = smsg
	return SIPExerRetOK
}

func SIPExerProcessResponse(msgVal *sgsip.SGSIPMessage, rmsg []byte, sipRes *sgsip.SGSIPMessage, skipauth *bool, smsg *string, sack *string, authUser string, authPassword string) int {
	if sgsip.SGSIPParseMessage(string(rmsg), sipRes) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to parse sip response\n%+v\n\n", string(rmsg))
		return SIPExerErrSIPMessageFormat
	}
	if sipRes.FLine.MType != sgsip.FLineResponse {
		return SIPExerRetOK
	}

	if cliops.raw || cliops.noparse {
		// input not parsed -- no further processing
		return sipRes.FLine.Code
	}

	if sipRes.FLine.Code >= 100 && sipRes.FLine.Code <= 199 {
		return sipRes.FLine.Code
	}

	if sipRes.CSeq.MethodId == sgsip.SIPMethodINVITE {
		if sgsip.SGSIPInviteToACKString(msgVal, sipRes, sack) < 0 {
			return SIPExerErrSIPMessageResponse
		}
	}

	if (sipRes.FLine.Code == 401) || (sipRes.FLine.Code == 407) {
		if *skipauth {
			return sipRes.FLine.Code
		}
		if len(authPassword) == 0 && len(cliops.akakey) == 0 {
			return sipRes.FLine.Code
		}
		hparams := map[string]string(nil)
		if sipRes.FLine.Code == 401 {
			hparams = SIPExerSelectDigestAuthParams(sipRes, "WWW-Authenticate", cliops.authalg)
			if hparams == nil {
				SIPExerPrintf(SIPExerLogError, "failed to select WWW-Authenticate (auth-alg=%s)\n", cliops.authalg)
				return SIPExerErrHeaderAuthGet
			}
		} else {
			hparams = SIPExerSelectDigestAuthParams(sipRes, "Proxy-Authenticate", cliops.authalg)
			if hparams == nil {
				SIPExerPrintf(SIPExerLogError, "failed to select Proxy-Authenticate (auth-alg=%s)\n", cliops.authalg)
				return SIPExerErrHeaderAuthGet
			}
		}
		s := strings.SplitN(*smsg, " ", 3)
		if len(s) != 3 {
			SIPExerPrintf(SIPExerLogError, "failed to get method and r-uri\n")
			return SIPExerErrSIPMessageFirstLine
		}

		hparams["method"] = s[0]
		hparams["uri"] = s[1]
		hparams["body"] = msgVal.Body.Content
		SIPExerPrintf(SIPExerLogDebug, "\nAuth params map:\n    %+v\n\n", hparams)
		authResponse := ""
		if strings.HasPrefix(strings.ToLower(hparams["algorithm"]), "akav1-") {
			akakey, err := hex.DecodeString(cliops.akakey)
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "failed to decode AKA-Key\n")
				return SIPExerErrAKAInvalidKey
			}
			var akaop []byte
			if len(cliops.akaop) > 0 {
				akaop, err = hex.DecodeString(cliops.akaop)
				if err != nil {
					SIPExerPrintf(SIPExerLogError, "failed to decode AKA-OP\n")
					return SIPExerErrAKAInvalidOP
				}
			}
			var akaopc []byte
			if len(cliops.akaopc) > 0 {
				akaopc, err = hex.DecodeString(cliops.akaopc)
				if err != nil {
					SIPExerPrintf(SIPExerLogError, "failed to decode AKA-OPc\n")
					return SIPExerErrAKAInvalidOPC
				}
			}
			akaamf, err := hex.DecodeString(cliops.akaamf)
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "failed to decode AKA-AMF\n")
				return SIPExerErrAKAInvalidAMF
			}
			authResponse, err = sgsip.SGAKAHandleChallenge(cliops.akauser, akakey, akaop, akaopc, akaamf, hparams)
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "failed to build AKA response header (%v)\n", err)
				return SIPExerErrAKAHeaderFailure
			}
		} else {
			var err error
			authResponse, err = sgsip.SGAuthBuildResponseBody(authUser, authPassword, cliops.ha1, hparams)
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "failed to build auth response header (%v)\n", err)
				return SIPExerErrHeaderAuthFailure
			}
		}
		if len(authResponse) > 0 {
			SIPExerPrintf(SIPExerLogDebug, "authentication header body: [[%s]]\n", authResponse)
			if sipRes.FLine.Code == 401 {
				sgsip.SGSIPMessageHeaderSet(msgVal, "Authorization", authResponse)
			} else {
				sgsip.SGSIPMessageHeaderSet(msgVal, "Proxy-Authorization", authResponse)
			}
			sgsip.SGSIPMessageViaUpdate(msgVal)
			sgsip.SGSIPMessageCSeqUpdate(msgVal, 1)
			if sgsip.SGSIPMessageToString(msgVal, smsg) != sgsip.SGSIPRetOK {
				SIPExerPrintf(SIPExerLogError, "failed to rebuild sip message\n")
				return SIPExerErrSIPMessageToString
			}
			return sipRes.FLine.Code
		} else {
			SIPExerPrintf(SIPExerLogError, "failed to get authentication response header\n")
			return SIPExerErrSIPMessageResponse
		}
	}
	return sipRes.FLine.Code
}

func SIPExerSetWriteTimeoutValue(seDlg *SIPExerDialog, tVal int) {
	// no write deadline on a shared UDP socket: it would apply to all its dialogs
	if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.SharedUDP == nil {
		seDlg.ConnUDP.Conn.SetWriteDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
	} else if seDlg.ProtoId == sgsip.ProtoTCP {
		seDlg.ConnTCP.Conn.SetWriteDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
	} else if seDlg.ProtoId == sgsip.ProtoTLS {
		seDlg.ConnTLS.Conn.SetWriteDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
	} else if seDlg.ProtoId == sgsip.ProtoWSS || seDlg.ProtoId == sgsip.ProtoWS {
		seDlg.ConnWSS.Conn.SetWriteDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
	}
}

func SIPExerSetWriteTimeout(seDlg *SIPExerDialog) {
	SIPExerSetWriteTimeoutValue(seDlg, cliops.timeoutwrite)
}

func SIPExerSetReadTimeoutValue(seDlg *SIPExerDialog, tVal int) int {
	var err error
	// one goroutine reads a shared UDP socket for all its dialogs: keep the deadline per dialog
	if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.SharedUDP != nil {
		seDlg.SharedDeadline = time.Now().Add(time.Millisecond * time.Duration(tVal))
	} else if seDlg.ProtoId == sgsip.ProtoUDP {
		err = seDlg.ConnUDP.Conn.SetReadDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrUDPSetTimeout
		}
	} else if seDlg.ProtoId == sgsip.ProtoTCP {
		err = seDlg.ConnTCP.Conn.SetReadDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrTCPSetReadTimeout
		}
	} else if seDlg.ProtoId == sgsip.ProtoTLS {
		err = seDlg.ConnTLS.Conn.SetReadDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
		if err != nil {
			return SIPExerErrTLSSetReadTimeout
		}
	} else if seDlg.ProtoId == sgsip.ProtoWSS || seDlg.ProtoId == sgsip.ProtoWS {
		err = seDlg.ConnWSS.Conn.SetReadDeadline(time.Now().Add(time.Millisecond * time.Duration(tVal)))
		if err != nil {
			return SIPExerErrWSSetReadTimeout
		}
		// reset write time needed for protocol's PING/PONG
		SIPExerSetWriteTimeoutValue(seDlg, tVal+cliops.timeoutwrite)
	}
	return SIPExerRetOK
}

func SIPExerSetReadTimeout(seDlg *SIPExerDialog) int {
	if seDlg.ProtoId == sgsip.ProtoUDP {
		return SIPExerSetReadTimeoutValue(seDlg, seDlg.TimeoutStep)
	} else {
		return SIPExerSetReadTimeoutValue(seDlg, cliops.timeout)
	}
}

func SIPExerDialogReadBytes(seDlg *SIPExerDialog) int {
	var err error

	if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.SharedUDP != nil {
		p, ok := SIPExerSharedRead(seDlg)
		if !ok {
			seDlg.RecvN = 0
			SIPExerPrintf(SIPExerLogDebug, "not receiving after %dms (shared socket)\n", seDlg.TimeoutVal)
			return SIPExerErrUDPReceiveTimeout
		}
		seDlg.RecvN = copy(seDlg.RecvBuf, p.Data)
		seDlg.ConnUDP.RcvAddr = p.Addr
		seDlg.RecvAddr = p.Addr.String()
	} else if seDlg.ProtoId == sgsip.ProtoUDP {
		var rcvAddr *net.UDPAddr
		seDlg.RecvN, rcvAddr, err = seDlg.ConnUDP.Conn.ReadFromUDP(seDlg.RecvBuf)
		if err != nil {
			SIPExerPrintf(SIPExerLogDebug, "not receiving after %dms (bytes %d - %v)\n", seDlg.TimeoutVal, seDlg.RecvN, err)
			if cliops.connectudp {
				if strings.Contains(err.Error(), "recvfrom: connection refused") {
					SIPExerPrintf(SIPExerLogError, "stop receiving - ICMP error\n")
					return SIPExerErrUDPICMPTimeout
				}
			}
			return SIPExerErrUDPReceiveTimeout
		} else {
			seDlg.ConnUDP.RcvAddr = rcvAddr
			seDlg.RecvAddr = rcvAddr.String()
		}
	} else if seDlg.ProtoId == sgsip.ProtoTCP {
		return SIPExerDialogReadStreamConn(seDlg, seDlg.ConnTCP.Conn, SIPExerErrTCPRead)
	} else if seDlg.ProtoId == sgsip.ProtoTLS {
		return SIPExerDialogReadStreamConn(seDlg, seDlg.ConnTLS.Conn, SIPExerErrTLSRead)
	} else if seDlg.ProtoId == sgsip.ProtoWSS || seDlg.ProtoId == sgsip.ProtoWS {
		return SIPExerDialogReadStreamConn(seDlg, seDlg.ConnWSS.Conn, SIPExerErrWSRead)
	}
	return SIPExerRetOK
}

func SIPExerSessionWaitAndRead(seDlg *SIPExerDialog) int {
	var smsg string = ""
	tStart := time.Now()
	tWait := seDlg.SessionWait
	for {
		SIPExerPrintf(SIPExerLogInfo, "waiting for %d milliseconds\n", tWait)

		ret := SIPExerSetReadTimeoutValue(seDlg, tWait)
		if ret < 0 {
			return ret
		}
		seDlg.RecvBuf = make([]byte, cliops.buffersize)
		ret = SIPExerDialogReadBytes(seDlg)
		tNow := time.Now()
		if tNow.UnixMilli()-tStart.UnixMilli() >= int64(seDlg.SessionWait) {
			break
		}
		if ret == SIPExerRetOK && seDlg.RecvN > 0 {
			SIPExerPrintf(SIPExerLogInfo, "packet-received: from=%s bytes=%d data=[[---", seDlg.RecvAddr, seDlg.RecvN)
			SIPExerMessagePrint("\n\n", string(seDlg.RecvBuf[:seDlg.RecvN]), "\n")
			SIPExerPrintf(SIPExerLogInfo, "---]]\n")
			rawBuf := string(seDlg.RecvBuf[:seDlg.RecvN])
			if len(rawBuf) > 16 {
				for _, sipRaw := range SIPExerSplitSIPMessages(rawBuf) {
					sipRcv := sgsip.SGSIPMessage{}
					if sgsip.SGSIPParseMessage(sipRaw, &sipRcv) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "skip failed to parse sip message\n%+v\n\n", sipRaw)
						continue
					}
					if sipRcv.FLine.MType == sgsip.FLineRequest {
						if sipRcv.FLine.MethodId == sgsip.SIPMethodINVITE {
							if sgsip.SGSIPMessageToResponseString(&sipRcv, "480", "Temporarily Unavailable", &smsg) != sgsip.SGSIPRetOK {
								SIPExerPrintf(SIPExerLogError, "failed to build sip response\n")
								return SIPExerErrSIPMessageToString
							}
						} else {
							if sgsip.SGSIPMessageToResponseString(&sipRcv, "200", "OK", &smsg) != sgsip.SGSIPRetOK {
								SIPExerPrintf(SIPExerLogError, "failed to build sip response\n")
								return SIPExerErrSIPMessageToString
							}
						}
						if sipRcv.FLine.MethodId == sgsip.SIPMethodBYE && seDlg.State < SIPExerDialogTerminated {
							seDlg.State = SIPExerDialogTerminated
						}
						SIPExerSetWriteTimeoutValue(seDlg, 1000)
						SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
						SIPExerMessagePrint("\n\n", smsg, "\n")
						SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
						SIPExerSendBytes(seDlg, []byte(smsg))
					}
				}
			}
		}
		tWait = int(tStart.UnixMilli() + int64(seDlg.SessionWait) - tNow.UnixMilli())
	}
	return SIPExerRetOK
}

func SIPExerParseContentLength(header string) int {
	for _, line := range strings.Split(header, "\r\n") {
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if ok && (strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "l")) {
			cl, err := strconv.Atoi(strings.TrimSpace(value))
			if err == nil && cl >= 0 {
				return cl
			}
		}
	}
	return 0
}

func SIPExerSplitSIPMessages(rawBuf string) []string {
	msgs := make([]string, 0, 4)
	data := rawBuf
	for {
		msg, rest, ok := SIPExerExtractNextSIPMessage(data)
		if !ok {
			data = strings.TrimLeft(data, "\r\n")
			if len(data) > 0 {
				msgs = append(msgs, data)
			}
			break
		}
		msgs = append(msgs, msg)
		data = rest
	}
	if len(msgs) == 0 && len(rawBuf) > 0 {
		msgs = append(msgs, rawBuf)
	}
	return msgs
}

func SIPExerExtractNextSIPMessage(rawBuf string) (string, string, bool) {
	data := strings.TrimLeft(rawBuf, "\r\n")
	if len(data) == 0 {
		return "", "", false
	}
	eoh := strings.Index(data, "\r\n\r\n")
	if eoh < 0 {
		return "", data, false
	}
	hlen := eoh + 4
	clen := SIPExerParseContentLength(data[0:eoh])
	// compare without adding to avoid an integer overflow for huge values
	if clen > len(data)-hlen {
		return "", data, false
	}
	mLen := hlen + clen
	return data[0:mLen], data[mLen:], true
}

func SIPExerDialogReadStreamConn(seDlg *SIPExerDialog, conn io.Reader, protoErr int) int {
	if len(seDlg.RecvRest) > 0 {
		if msg, rest, ok := SIPExerExtractNextSIPMessage(seDlg.RecvRest); ok {
			seDlg.RecvRest = rest
			seDlg.RecvBuf = []byte(msg)
			seDlg.RecvN = len(msg)
			return SIPExerRetOK
		}
	}

	for {
		readBuf := make([]byte, cliops.buffersize)
		n, err := conn.Read(readBuf)
		// Readers may return data and an error together, including the final
		// complete response with EOF. Consume those bytes before the error.
		if n > 0 {
			seDlg.RecvRest += string(readBuf[:n])
			if msg, rest, ok := SIPExerExtractNextSIPMessage(seDlg.RecvRest); ok {
				seDlg.RecvRest = rest
				seDlg.RecvBuf = []byte(msg)
				seDlg.RecvN = len(msg)
				return SIPExerRetOK
			}
		}
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "not receiving after %dms (bytes %d - %v)\n", cliops.timeout, n, err)
			return protoErr
		}
	}
}

// SIPExerDNSTarget is the shared DNS answer of one -idd/-iddr target
type SIPExerDNSTarget struct {
	mu      sync.Mutex
	addrs   []*net.UDPAddr
	expires time.Time
	busy    bool
}

// SIPExerDNSRefresh is how often a -idd/-iddr target is looked up again in the background, like a 60 s record TTL
const SIPExerDNSRefresh = 60 * time.Second

var dnsTargets sync.Map

// SIPExerDNSLookup returns all addresses of hostPort for afProto (udp prefers IPv4, as net.ResolveUDPAddr)
func SIPExerDNSLookup(afProto string, hostPort string) ([]*net.UDPAddr, error) {
	host, sport, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", sport)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var v4, v6 []*net.UDPAddr
	for _, ip := range ips {
		a := &net.UDPAddr{IP: ip.IP, Port: port, Zone: ip.Zone}
		if ip.IP.To4() != nil {
			v4 = append(v4, a)
		} else {
			v6 = append(v6, a)
		}
	}
	addrs := v6
	if afProto == "udp4" || (afProto != "udp6" && len(v4) > 0) {
		addrs = v4
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no %s address for %s", afProto, host)
	}
	return addrs, nil
}

// SIPExerDNSTargetAddr picks a random address of the target's last DNS answer; only the first lookup blocks
func SIPExerDNSTargetAddr(afProto string, hostPort string) (*net.UDPAddr, error) {
	key := afProto + " " + hostPort
	v, ok := dnsTargets.Load(key)
	if !ok {
		v, _ = dnsTargets.LoadOrStore(key, &SIPExerDNSTarget{})
	}
	t := v.(*SIPExerDNSTarget)
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.addrs) == 0 {
		// unlocked: the resolver merges concurrent first lookups, and a failed one does not queue the next
		t.mu.Unlock()
		addrs, err := SIPExerDNSLookup(afProto, hostPort)
		t.mu.Lock()
		if err != nil {
			return nil, err
		}
		t.addrs = addrs
		t.expires = time.Now().Add(SIPExerDNSRefresh)
	} else if !t.busy && time.Now().After(t.expires) {
		// sends keep the last answer while it is refreshed: a slow lookup never blocks them
		t.busy = true
		go func() {
			addrs, err := SIPExerDNSLookup(afProto, hostPort)
			t.mu.Lock()
			if err == nil {
				t.addrs = addrs
			} else {
				SIPExerPrintf(SIPExerLogError, "in-dialog-dns: failed to refresh %s - %v (keeping %d addresses)\n", hostPort, err, len(t.addrs))
			}
			t.expires = time.Now().Add(SIPExerDNSRefresh)
			t.busy = false
			t.mu.Unlock()
		}()
	}
	return t.addrs[mathrand.Intn(len(t.addrs))], nil
}

func SIPExerResolveDialogTarget(seDlg *SIPExerDialog) int {
	if len(seDlg.TargetHostPort) == 0 {
		return SIPExerRetOK
	}
	host, _, err := net.SplitHostPort(seDlg.TargetHostPort)
	if err != nil {
		host = seDlg.TargetHostPort
	}
	if net.ParseIP(host) != nil {
		// IP literal target - DNS re-resolution would be a no-op
		SIPExerPrintf(SIPExerLogDebug, "in-dialog-dns: target %s is an IP literal, skipping DNS re-resolution\n", seDlg.TargetHostPort)
		return SIPExerRetOK
	}
	if seDlg.ProtoId != sgsip.ProtoUDP || cliops.connectudp {
		SIPExerPrintf(SIPExerLogInfo, "in-dialog-dns: re-resolution applies only to connectionless UDP, not applied for %s target %s (connection pinned to %s)\n",
			seDlg.Proto, seDlg.TargetHostPort, seDlg.TargetAddr)
		return SIPExerRetOK
	}
	dstAddr, err := SIPExerDNSTargetAddr(seDlg.TargetAFProto, seDlg.TargetHostPort)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "in-dialog-dns: failed to resolve %s - %v\n", seDlg.TargetHostPort, err)
		return SIPExerErrResolveDstUDPAddr
	}
	newTarget := dstAddr.String()
	if newTarget != seDlg.TargetAddr {
		SIPExerPrintf(SIPExerLogInfo, "in-dialog-dns: target %s re-resolved %s -> %s\n",
			seDlg.TargetHostPort, seDlg.TargetAddr, newTarget)
	} else {
		SIPExerPrintf(SIPExerLogDebug, "in-dialog-dns: target %s re-resolved to %s (unchanged)\n",
			seDlg.TargetHostPort, newTarget)
	}
	seDlg.ConnUDP.DstAddr = dstAddr
	seDlg.TargetAddr = newTarget
	return SIPExerRetOK
}

func SIPExerInDialogSocket(seDlg *SIPExerDialog, bmsg []byte) int {
	if seDlg.ProtoId != sgsip.ProtoUDP || cliops.connectudp || seDlg.InitConnUDP == nil {
		SIPExerPrintf(SIPExerLogInfo, "in-dialog-socket: applies only to connectionless UDP, not applied for %s\n", seDlg.Proto)
		return SIPExerRetOK
	}
	// retransmissions keep the current socket
	if bytes.Equal(bmsg, seDlg.InDialogReq) {
		return SIPExerRetOK
	}
	lAddr := &net.UDPAddr{IP: seDlg.InitConnUDP.LocalAddr().(*net.UDPAddr).IP}
	conn, err := net.ListenUDP(seDlg.TargetAFProto, lAddr)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "in-dialog-socket: failed to open udp socket - %v\n", err)
		return SIPExerErrUDPSocket
	}
	// the new socket also takes far-end requests until the next in-dialog request
	prevAddr := seDlg.ConnUDP.Conn.LocalAddr()
	SIPExerInDialogSocketRestore(seDlg)
	seDlg.ConnUDP.Conn = conn
	seDlg.InDialogReq = append([]byte(nil), bmsg...)
	SIPExerSetWriteTimeout(seDlg)
	SIPExerPrintf(SIPExerLogInfo, "in-dialog-socket: sending from %s (replacing %s)\n",
		conn.LocalAddr(), prevAddr)
	return SIPExerRetOK
}

func SIPExerInDialogSocketRestore(seDlg *SIPExerDialog) {
	if seDlg.ConnUDP == nil || seDlg.InitConnUDP == nil || seDlg.ConnUDP.Conn == seDlg.InitConnUDP {
		return
	}
	seDlg.ConnUDP.Conn.Close()
	seDlg.ConnUDP.Conn = seDlg.InitConnUDP
	seDlg.InDialogReq = nil
}

func SIPExerSendBytes(seDlg *SIPExerDialog, bmsg []byte) int {
	var err error
	isReply := bytes.HasPrefix(bmsg, []byte("SIP/2.0 "))
	// an ACK to a non-2xx goes where its INVITE went
	if (cliops.indialogdns || cliops.indialogdnsr) && !isReply &&
		!(seDlg.State == SIPExerDialogTerminated && bytes.HasPrefix(bmsg, []byte("ACK "))) {
		rtx := bytes.Equal(bmsg, seDlg.InDialogDNSReq)
		// -idd: re-resolve each request but the first (resolved with the dialog)
		// -iddr: re-resolve each request retransmission
		if (cliops.indialogdns && !rtx && seDlg.InDialogDNSReq != nil) || (cliops.indialogdnsr && rtx) {
			SIPExerResolveDialogTarget(seDlg)
			// the lookup may outlast the write deadline set by the caller
			SIPExerSetWriteTimeout(seDlg)
		}
		seDlg.InDialogDNSReq = append([]byte(nil), bmsg...)
	}
	if cliops.indialogsocket && !isReply &&
		(seDlg.State == SIPExerDialogAnswered || seDlg.State == SIPExerDialogConfirmed) {
		if ret := SIPExerInDialogSocket(seDlg, bmsg); ret < 0 {
			return ret
		}
	}
	if seDlg.ProtoId == sgsip.ProtoUDP {
		if seDlg.SharedUDP != nil {
			SIPExerSharedRegister(seDlg, bmsg)
		}
		if cliops.connectudp {
			_, err = seDlg.ConnUDP.Conn.Write(bmsg)
		} else if isReply && seDlg.ConnUDP.RcvAddr != nil {
			// replies go back to the request source, as on stream connections
			if seDlg.ConnUDP.RcvAddr.String() != seDlg.TargetAddr {
				SIPExerPrintf(SIPExerLogInfo, "sending reply to %s (request source), not to target %s\n",
					seDlg.ConnUDP.RcvAddr, seDlg.TargetAddr)
			}
			_, err = seDlg.ConnUDP.Conn.WriteToUDP(bmsg, seDlg.ConnUDP.RcvAddr)
		} else {
			_, err = seDlg.ConnUDP.Conn.WriteToUDP(bmsg, seDlg.ConnUDP.DstAddr)
		}
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error writing on udp (connect: %v) - %v\n", cliops.connectudp, err)
			return SIPExerErrUDPWrite
		}
	} else if seDlg.ProtoId == sgsip.ProtoTCP {
		_, err = seDlg.ConnTCP.Conn.Write(bmsg)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error writing on tcp - %v\n", err)
			return SIPExerErrTCPWrite
		}
	} else if seDlg.ProtoId == sgsip.ProtoTLS {
		_, err = seDlg.ConnTLS.Conn.Write(bmsg)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error writing on tls - %v\n", err)
			return SIPExerErrTLSWrite
		}
	} else if seDlg.ProtoId == sgsip.ProtoWSS || seDlg.ProtoId == sgsip.ProtoWS {
		_, err = seDlg.ConnWSS.Conn.Write(bmsg)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error writing on ws - %v\n", err)
			return SIPExerErrWSWrite
		}
	} else {
		return SIPExerRetErr
	}
	return SIPExerRetOK
}

func SIPExerFindRequestStartInBuffer(rawBuf string, reqMethod string) int {
	reqSep := "\r\n" + reqMethod + " "
	idxReq := strings.Index(rawBuf, "\r\n"+reqSep)
	if idxReq >= 0 {
		return idxReq + 4
	}
	idxReq = strings.Index(rawBuf, reqSep+"sip:")
	if idxReq < 0 {
		idxReq = strings.Index(rawBuf, reqSep+"sips:")
		if idxReq < 0 {
			idxReq = strings.Index(rawBuf, reqSep+"tel:")
			if idxReq < 0 {
				return idxReq
			}
		}
	}

	return idxReq + 2
}

// SIPExerDialogSetLastRequest stores a new in-dialog request (e.g., BYE), so that
// its responses (e.g., auth challenges) are processed against it
func SIPExerDialogSetLastRequest(seDlg *SIPExerDialog, smsg string) int {
	seDlg.LastRequest = new(sgsip.SGSIPMessage)
	if sgsip.SGSIPParseMessage(smsg, seDlg.LastRequest) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to parse sip request\n%+v\n\n", smsg)
		return SIPExerErrSIPMessageFormat
	}
	return SIPExerRetOK
}

// SIPExerDialogRequestIsInvite tells if the request being sent in the dialog is an INVITE
func SIPExerDialogRequestIsInvite(seDlg *SIPExerDialog) bool {
	req := seDlg.FirstRequest
	if seDlg.LastRequest != nil {
		req = seDlg.LastRequest
	}
	return req != nil && req.FLine.MethodId == sgsip.SIPMethodINVITE
}

// SIPExerSubscribeRefresh turns the last SUBSCRIBE into an in-dialog refresh
func SIPExerSubscribeRefresh(seDlg *SIPExerDialog, smsg *string) int {
	var hv string
	sgsip.SGSIPMessageHeaderGet(seDlg.FirstRequest, "To", &hv)
	if !strings.Contains(hv, ";tag=") {
		// the dialog-creating 2xx gives the To-tag and the route set
		sgsip.SGSIPMessageHeaderGet(seDlg.LastResponse, "To", &hv)
		sgsip.SGSIPMessageHeaderSet(seDlg.FirstRequest, "To", hv)
		var rts []string
		for _, h := range seDlg.LastResponse.Headers {
			if h.HType == sgsip.HeaderTypeRecordRoute {
				for _, r := range strings.Split(h.Body, ",") {
					rts = append([]string{strings.TrimSpace(r)}, rts...)
				}
			}
		}
		if len(rts) > 0 {
			sgsip.SGSIPMessageHeaderSet(seDlg.FirstRequest, "Route", strings.Join(rts, ", "))
		}
	}
	if sgsip.SGSIPMessageGetContactURI(seDlg.LastResponse, &hv) == sgsip.SGSIPRetOK {
		seDlg.FirstRequest.FLine.URI = hv
		seDlg.FirstRequest.FLine.Val = "SUBSCRIBE " + hv + " SIP/2.0"
	}
	sgsip.SGSIPMessageViaUpdate(seDlg.FirstRequest)
	sgsip.SGSIPMessageCSeqUpdate(seDlg.FirstRequest, 1)
	if sgsip.SGSIPMessageToString(seDlg.FirstRequest, smsg) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to build sip subscribe refresh\n")
		return SIPExerErrSIPMessageToString
	}
	return SIPExerRetOK
}

// SIPExerStaleResponse tells if a received response belongs to an earlier request
func SIPExerStaleResponse(reqMsg *sgsip.SGSIPMessage, rmsg []byte) bool {
	var qcid, rcid string
	if sgsip.SGSIPMessageHeaderGet(reqMsg, "Call-ID", &qcid) != sgsip.SGSIPRetOK {
		return false
	}
	rsp := sgsip.SGSIPMessage{}
	if sgsip.SGSIPParseMessage(string(rmsg), &rsp) != sgsip.SGSIPRetOK || rsp.FLine.MType != sgsip.FLineResponse {
		return false
	}
	sgsip.SGSIPMessageHeaderGet(&rsp, "Call-ID", &rcid)
	return rcid != qcid || rsp.CSeq.Number != reqMsg.CSeq.Number
}

// SIPExerSubscribeRestart turns the dialog back into a new initial SUBSCRIBE
func SIPExerSubscribeRestart(seDlg *SIPExerDialog, smsg *string) int {
	initReq := seDlg.FirstRequest.Data
	// keep stream bytes already read past the failed response
	recvRest := seDlg.RecvRest
	SIPExerDialogResetForRequest(seDlg)
	seDlg.RecvRest = recvRest
	seDlg.FirstRequest = new(sgsip.SGSIPMessage)
	if sgsip.SGSIPParseMessage(initReq, seDlg.FirstRequest) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to parse sip subscribe\n")
		return SIPExerErrSIPMessageFormat
	}
	// a new dialog needs a new Call-ID and From tag
	sgsip.SGSIPMessageHeaderSet(seDlg.FirstRequest, "Call-ID", SIPExerMakeCallID(cliops.callidprefix))
	var hv string
	sgsip.SGSIPMessageHeaderGet(seDlg.FirstRequest, "From", &hv)
	if i := strings.Index(hv, ";tag="); i >= 0 {
		rest := ""
		if j := strings.Index(hv[i+5:], ";"); j >= 0 {
			rest = hv[i+5+j:]
		}
		hv = hv[:i] + rest
	}
	sgsip.SGSIPMessageHeaderSet(seDlg.FirstRequest, "From", hv+";tag="+uuid.New().String())
	sgsip.SGSIPMessageViaUpdate(seDlg.FirstRequest)
	if sgsip.SGSIPMessageToString(seDlg.FirstRequest, smsg) != sgsip.SGSIPRetOK {
		SIPExerPrintf(SIPExerLogError, "failed to build sip subscribe\n")
		return SIPExerErrSIPMessageToString
	}
	seDlg.RecvBuf = make([]byte, cliops.buffersize)
	return SIPExerRetOK
}

func SIPExerDialogLoop(tplstr string, tplfields map[string]any, seDlg *SIPExerDialog) int {
	var smsg string = ""
	var sack string = ""
	var err error
	var wmsg []byte
	var skipsend bool = false
	var transactionDeadline time.Time
	// subscribe-session window, started by the first 2xx
	var sessionEnd time.Time
	// a re-subscribe after a failure is in progress
	var resubscribing bool = false

	// subscribe-session: replace a failed subscription with a new one while the window lasts
	resubscribe := func(code int) bool {
		if !cliops.subscribesession || sessionEnd.IsZero() {
			return false
		}
		if resubscribing {
			// wait one transaction timeout between failed re-subscribes
			seDlg.SessionWait = cliops.timeout
			if left := int(time.Until(sessionEnd).Milliseconds()); left < seDlg.SessionWait {
				seDlg.SessionWait = left
			}
			if seDlg.SessionWait > 0 {
				SIPExerSessionWaitAndRead(seDlg)
			}
		}
		if time.Until(sessionEnd) <= 0 {
			return false
		}
		if cliops.indialogdns {
			// the failed target may be down: the new dialog resolves it again
			SIPExerResolveDialogTarget(seDlg)
		}
		SIPExerPrintf(SIPExerLogInfo, "subscription failed (%d) - sending a new subscribe\n", code)
		if SIPExerSubscribeRestart(seDlg, &smsg) < 0 {
			return false
		}
		wmsg = []byte(smsg)
		transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
		SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
		SIPExerMessagePrint("\n\n", smsg, "\n")
		SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
		resubscribing = true
		return true
	}

	// if no --auth-csv, fall back to the global -au/-ap values.
	seDlg.AuthUser = cliops.authuser
	seDlg.AuthPassword = cliops.authapassword
	if v, ok := tplfields["authuser"]; ok {
		if s := fmt.Sprint(v); len(s) > 0 {
			seDlg.AuthUser = s
		}
	}
	if v, ok := tplfields["authpassword"]; ok {
		if s := fmt.Sprint(v); len(s) > 0 {
			seDlg.AuthPassword = s
		}
	}
	if len(seDlg.AuthUser) == 0 {
		seDlg.AuthUser = fmt.Sprint(tplfields["fuser"])
	}

	// per-dialog copy of sessionwait
	seDlg.SessionWait = cliops.sessionwait

	seDlg.FirstRequest = new(sgsip.SGSIPMessage)
	ret := SIPExerPrepareMessage(tplstr, tplfields, seDlg.Proto, seDlg.LocalAddr, seDlg.TargetAddr, seDlg.FirstRequest)
	if ret != 0 {
		SIPExerPrintf(SIPExerLogError, "error preparing the message: %d\n", ret)
		return ret
	}
	smsg = seDlg.FirstRequest.Data
	if sipexerRTPAudio != nil && seDlg.FirstRequest.FLine.MethodId == sgsip.SIPMethodINVITE {
		if ret = SIPExerRTPOpen(seDlg); ret < 0 {
			return ret
		}
		defer SIPExerRTPClose(seDlg)
		if seDlg.SessionWait <= 0 {
			// keep the call for the duration of the audio, then send BYE
			seDlg.SessionWait = SIPExerRTPPacketCount(sipexerRTPAudio)*SIPExerRTPPtime + 200
		}
	}
	SIPExerPrintf(SIPExerLogInfo, "local socket address: %v (%v)\n", seDlg.LocalAddr, seDlg.Proto)
	SIPExerPrintf(SIPExerLogInfo, "local via address: %v\n", tplfields["viaaddr"])
	SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
	SIPExerMessagePrint("\n\n", smsg, "\n")
	SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")

	wmsg = []byte(smsg)

	seDlg.RecvBuf = make([]byte, cliops.buffersize)
	transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
	// retransmissions loop
	for {
		if !skipsend && ((seDlg.ProtoId != sgsip.ProtoUDP && seDlg.State != SIPExerDialogEarly) || seDlg.Resend) {
			SIPExerSetWriteTimeout(seDlg)
			ret = SIPExerSendBytes(seDlg, wmsg)
			if ret < 0 {
				return ret
			}
			if seDlg.State == SIPExerDialogInit {
				seDlg.State = SIPExerDialogStarted
			}
		}
		skipsend = false

		seDlg.RecvN = 0
		transactionTimeout := false
		if seDlg.ProtoId == sgsip.ProtoUDP {
			readDeadline := time.Now().Add(time.Millisecond * time.Duration(seDlg.TimeoutStep))
			if !readDeadline.Before(transactionDeadline) {
				readDeadline = transactionDeadline
				transactionTimeout = true
			}
			if seDlg.SharedUDP != nil {
				seDlg.SharedDeadline = readDeadline
			} else if err = seDlg.ConnUDP.Conn.SetReadDeadline(readDeadline); err != nil {
				SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
				return SIPExerErrUDPSetTimeout
			}
			ret = SIPExerRetOK
		} else {
			ret = SIPExerSetReadTimeout(seDlg)
		}
		if ret < 0 {
			return ret
		}
		ret = SIPExerDialogReadBytes(seDlg)
		if ret < 0 {
			if cliops.callself && !seDlg.CallSelfBye && seDlg.AckRequest != nil {
				if cliops.callduration > 0 {
					time.Sleep(time.Millisecond * time.Duration(cliops.callduration))
				}
				if sgsip.SGSIPACKToByeString(seDlg.AckRequest, &smsg) != sgsip.SGSIPRetOK {
					SIPExerPrintf(SIPExerLogError, "failed to build sip bye message\n")
					return SIPExerErrSIPMessageToString
				}
				if lret := SIPExerDialogSetLastRequest(seDlg, smsg); lret < 0 {
					return lret
				}
				wmsg = []byte(smsg)
				SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
				SIPExerMessagePrint("\n\n", smsg, "\n")
				SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
				if seDlg.ProtoId == sgsip.ProtoUDP {
					seDlg.TimeoutStep = cliops.timert1
					seDlg.TimeoutVal = seDlg.TimeoutStep
					transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
					seDlg.Resend = true
				} else {
					seDlg.Resend = false
					seDlg.State = SIPExerDialogEarly
				}
				SIPExerSetWriteTimeout(seDlg)
				ret = SIPExerSendBytes(seDlg, wmsg)
				if ret < 0 {
					return ret
				}
				seDlg.CallSelfBye = true
				if seDlg.ProtoId != sgsip.ProtoUDP {
					seDlg.Resend = false
					seDlg.State = SIPExerDialogEarly
				}
				seDlg.RecvBuf = make([]byte, cliops.buffersize)
				continue
			}
			if seDlg.ProtoId == sgsip.ProtoUDP && ret == SIPExerErrUDPReceiveTimeout {
				// Timer B/F is independent of the retransmission interval and keeps
				// running when a provisional response changes that interval.
				if !transactionTimeout && time.Now().Before(transactionDeadline) {
					seDlg.TimeoutStep *= 2
					if !SIPExerDialogRequestIsInvite(seDlg) && seDlg.TimeoutStep > cliops.timert2 {
						// RFC 3261 17.1.2.2: non-INVITE interval is capped at T2;
						// INVITE (17.1.1.2) keeps doubling until the timeout
						seDlg.TimeoutStep = cliops.timert2
					}
					remaining := time.Until(transactionDeadline)
					elapsed := cliops.timeout - int(remaining/time.Millisecond)
					seDlg.TimeoutVal = elapsed + seDlg.TimeoutStep
					if seDlg.TimeoutVal > cliops.timeout {
						seDlg.TimeoutVal = cliops.timeout
					}
					SIPExerPrintf(SIPExerLogInfo, "trying again - new timeout at %dms\n", seDlg.TimeoutVal)
					continue
				}
				SIPExerPrintf(SIPExerLogError, "error reading - bytes %d - %v\n", seDlg.RecvN, err)
				if resubscribe(408) {
					continue
				}
				return SIPExerErrUDPReceiveTimeout
			} else {
				return ret
			}
		}

		if seDlg.RecvN > 0 {
			// absorb 1xx responses or deal with 401/407 auth challenges
			SIPExerPrintf(SIPExerLogInfo, "message-received: from=%s bytes=%d data=[[---", seDlg.RecvAddr, seDlg.RecvN)
			SIPExerMessagePrint("\n\n", string(seDlg.RecvBuf[:seDlg.RecvN]), "\n")
			SIPExerPrintf(SIPExerLogInfo, "---]]\n")
			seDlg.LastResponse = new(sgsip.SGSIPMessage)
			reqMsg := seDlg.FirstRequest
			if seDlg.LastRequest != nil {
				reqMsg = seDlg.LastRequest
			}
			if cliops.subscribesession && SIPExerStaleResponse(reqMsg, seDlg.RecvBuf[:seDlg.RecvN]) {
				// a late response to an earlier request - read again without re-sending
				skipsend = true
				seDlg.RecvBuf = make([]byte, cliops.buffersize)
				continue
			}
			ret = SIPExerProcessResponse(reqMsg, seDlg.RecvBuf[:seDlg.RecvN], seDlg.LastResponse, &seDlg.SkipAuth, &smsg, &sack, seDlg.AuthUser, seDlg.AuthPassword)
			if ret < 0 {
				return ret
			}
			if seDlg.LastResponse.FLine.MType == sgsip.FLineResponse {
				SIPExerRecordSIPStatus(seDlg.LastResponse.FLine.Code)
			}
			if cliops.callself && seDlg.LastResponse.FLine.MType == sgsip.FLineRequest {
				if seDlg.LastResponse.FLine.MethodId == sgsip.SIPMethodINVITE {
					for _, resp := range []struct {
						code   string
						reason string
					}{
						{code: "100", reason: "Trying"},
						{code: "180", reason: "Ringing"},
					} {
						if sgsip.SGSIPMessageToResponseString(seDlg.LastResponse, resp.code, resp.reason, &smsg) != sgsip.SGSIPRetOK {
							SIPExerPrintf(SIPExerLogError, "failed to build %s response\n", resp.code)
							return SIPExerErrSIPMessageToString
						}
						SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
						SIPExerMessagePrint("\n\n", smsg, "\n")
						SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
						SIPExerSetWriteTimeout(seDlg)
						ret = SIPExerSendBytes(seDlg, []byte(smsg))
						if ret < 0 {
							return ret
						}
					}
					if cliops.ringtime > 0 {
						time.Sleep(time.Millisecond * time.Duration(cliops.ringtime))
					}
					if sgsip.SGSIPMessageToResponseString(seDlg.LastResponse, "200", "OK", &smsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build 200 response\n")
						return SIPExerErrSIPMessageToString
					}
					invRpl := sgsip.SGSIPMessage{}
					if sgsip.SGSIPParseMessage(smsg, &invRpl) == sgsip.SGSIPRetOK {
						if cliops.callself {
							uuri := sgsip.SGSIPURI{}
							sa := sgsip.SGSIPSocketAddress{}
							if sgsip.SGSIPParseSocketAddress(seDlg.LocalAddr, &sa) != sgsip.SGSIPRetOK {
								sa = sgsip.SGSIPSocketAddress{
									Proto:   seDlg.Proto,
									ProtoId: seDlg.ProtoId,
									Addr:    "127.0.0.1",
									Port:    "5060",
									PortNo:  5060,
								}
							}
							// LocalAddr parsing defaults to UDP when no explicit proto prefix is present.
							// For call-self 200 OK Contact we must force the active dialog transport.
							sa.Proto = seDlg.Proto
							sa.ProtoId = seDlg.ProtoId
							if len(strings.TrimSpace(sa.Addr)) == 0 {
								sa.Addr = "127.0.0.1"
							}
							if len(strings.TrimSpace(sa.Port)) == 0 {
								sa.Port = "5060"
								sa.PortNo = 5060
							}
							sgsip.SGSocketAddressToSIPURI(&sa, fmt.Sprint(tplfields["fuser"]), 1, &uuri)
							sgsip.SGSIPMessageHeaderSet(&invRpl, "Contact", "<"+uuri.Val+">")
							if sgsip.SGSIPMessageToString(&invRpl, &smsg) != sgsip.SGSIPRetOK {
								SIPExerPrintf(SIPExerLogError, "failed to rebuild 200 response\n")
								return SIPExerErrSIPMessageToString
							}
							sackLocal := ""
							if sgsip.SGSIPInviteToACKString(seDlg.LastResponse, &invRpl, &sackLocal) == sgsip.SGSIPRetOK {
								ackReq := sgsip.SGSIPMessage{}
								if sgsip.SGSIPParseMessage(sackLocal, &ackReq) == sgsip.SGSIPRetOK {
									seDlg.AckRequest = &ackReq
								}
							}
						}
					}
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", smsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					SIPExerSetWriteTimeout(seDlg)
					ret = SIPExerSendBytes(seDlg, []byte(smsg))
					if ret < 0 {
						return ret
					}
					if seDlg.ProtoId == sgsip.ProtoUDP {
						seDlg.State = SIPExerDialogAnswered
					} else {
						// keep listening without re-sending the original INVITE on reliable transports
						seDlg.Resend = false
						seDlg.State = SIPExerDialogEarly
					}
					seDlg.RecvBuf = make([]byte, cliops.buffersize)
					continue
				}
				if seDlg.LastResponse.FLine.MethodId == sgsip.SIPMethodACK {
					if cliops.callself && !seDlg.CallSelfBye {
						if cliops.callduration > 0 {
							time.Sleep(time.Millisecond * time.Duration(cliops.callduration))
						}
						if sgsip.SGSIPACKToByeString(seDlg.LastResponse, &smsg) != sgsip.SGSIPRetOK {
							SIPExerPrintf(SIPExerLogError, "failed to build sip bye message\n")
							return SIPExerErrSIPMessageToString
						}
						if lret := SIPExerDialogSetLastRequest(seDlg, smsg); lret < 0 {
							return lret
						}
						wmsg = []byte(smsg)
						SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
						SIPExerMessagePrint("\n\n", smsg, "\n")
						SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
						if seDlg.ProtoId == sgsip.ProtoUDP {
							seDlg.TimeoutStep = cliops.timert1
							seDlg.TimeoutVal = seDlg.TimeoutStep
							transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
							seDlg.Resend = true
						} else {
							seDlg.Resend = false
							seDlg.State = SIPExerDialogEarly
						}
						SIPExerSetWriteTimeout(seDlg)
						ret = SIPExerSendBytes(seDlg, wmsg)
						if ret < 0 {
							return ret
						}
						seDlg.CallSelfBye = true
					}
					seDlg.State = SIPExerDialogConfirmed
					if seDlg.ProtoId != sgsip.ProtoUDP {
						seDlg.Resend = false
						seDlg.State = SIPExerDialogEarly
					}

					// Reliable transports may deliver multiple SIP requests in one read (e.g. ACK + BYE).
					rawBuf := string(seDlg.RecvBuf[:seDlg.RecvN])
					idxBYE := SIPExerFindRequestStartInBuffer(rawBuf, "BYE")
					if idxBYE >= 0 {
						bmsg := rawBuf[idxBYE+4:]
						byeReq := sgsip.SGSIPMessage{}
						if sgsip.SGSIPParseMessage(bmsg, &byeReq) == sgsip.SGSIPRetOK &&
							byeReq.FLine.MType == sgsip.FLineRequest &&
							byeReq.FLine.MethodId == sgsip.SIPMethodBYE {
							if sgsip.SGSIPMessageToResponseString(&byeReq, "200", "OK", &smsg) != sgsip.SGSIPRetOK {
								SIPExerPrintf(SIPExerLogError, "failed to build 200 response to bundled BYE\n")
								return SIPExerErrSIPMessageToString
							}
							SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
							SIPExerMessagePrint("\n\n", smsg, "\n")
							SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
							SIPExerSetWriteTimeout(seDlg)
							ret = SIPExerSendBytes(seDlg, []byte(smsg))
							if ret < 0 {
								return ret
							}
							seDlg.State = SIPExerDialogTerminated
							return SIPExerRetOK
						}
					}
					seDlg.RecvBuf = make([]byte, cliops.buffersize)
					continue
				}
				if seDlg.LastResponse.FLine.MethodId == sgsip.SIPMethodBYE {
					if sgsip.SGSIPMessageToResponseString(seDlg.LastResponse, "200", "OK", &smsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build 200 response to BYE\n")
						return SIPExerErrSIPMessageToString
					}
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", smsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					SIPExerSetWriteTimeout(seDlg)
					ret = SIPExerSendBytes(seDlg, []byte(smsg))
					if ret < 0 {
						return ret
					}
					seDlg.State = SIPExerDialogTerminated
					return SIPExerRetOK
				}
				if sgsip.SGSIPMessageToResponseString(seDlg.LastResponse, "200", "OK", &smsg) == sgsip.SGSIPRetOK {
					SIPExerSetWriteTimeout(seDlg)
					ret = SIPExerSendBytes(seDlg, []byte(smsg))
					if ret < 0 {
						return ret
					}
				}
				seDlg.RecvBuf = make([]byte, cliops.buffersize)
				continue
			}
			if seDlg.LastResponse.FLine.MType == sgsip.FLineRequest {
				// request received while waiting for the response - reply to it
				// and read again, without re-sending the request
				if seDlg.LastResponse.FLine.MethodId != sgsip.SIPMethodACK {
					rcode, rreason := "200", "OK"
					if seDlg.LastResponse.FLine.MethodId == sgsip.SIPMethodINVITE {
						rcode, rreason = "480", "Temporarily Unavailable"
					}
					rsmsg := ""
					if sgsip.SGSIPMessageToResponseString(seDlg.LastResponse, rcode, rreason, &rsmsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build sip response\n")
						return SIPExerErrSIPMessageToString
					}
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", rsmsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					SIPExerSetWriteTimeout(seDlg)
					ret = SIPExerSendBytes(seDlg, []byte(rsmsg))
					if ret < 0 {
						return ret
					}
				}
				skipsend = true
				seDlg.RecvBuf = make([]byte, cliops.buffersize)
				continue
			}
			if ret/100 == 1 {
				// 1xx response - read again. An INVITE is not re-sent any more,
				// a non-INVITE request keeps being re-sent every T2 (RFC 3261 17.1.2.2)
				if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.LastResponse.CSeq.MethodId != sgsip.SIPMethodINVITE {
					seDlg.TimeoutStep = cliops.timert2
					// Timer E was reset to T2, so wait for it before retransmitting.
					skipsend = true
				} else {
					seDlg.Resend = false
				}
				if seDlg.State == SIPExerDialogStarted {
					seDlg.State = SIPExerDialogEarly
				}
				seDlg.RecvBuf = make([]byte, cliops.buffersize)
				continue
			}
			if ret/100 == 2 {
				if seDlg.State == SIPExerDialogEarly || seDlg.State == SIPExerDialogStarted {
					seDlg.State = SIPExerDialogAnswered
				}
			}
			if ret/100 >= 3 {
				if seDlg.State <= SIPExerDialogEarly {
					seDlg.State = SIPExerDialogTerminated
				}
			}
			if seDlg.LastResponse.FLine.MType == sgsip.FLineResponse &&
				seDlg.LastResponse.CSeq.MethodId == sgsip.SIPMethodINVITE {
				SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
				SIPExerMessagePrint("\n\n", sack, "\n")
				SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
				if seDlg.SessionWait > 0 && ret >= 200 && ret < 300 {
					// store 200-ack in dialog structure
					seDlg.AckRequest = new(sgsip.SGSIPMessage)
					if sgsip.SGSIPParseMessage(sack, seDlg.AckRequest) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to parse ack message\n%+v\n\n", sack)
						return SIPExerErrSIPMessageFormat
					}
				}
				SIPExerSetWriteTimeout(seDlg)
				ret1 := SIPExerSendBytes(seDlg, []byte(sack))
				if ret1 < 0 {
					return ret
				}
				if cliops.callself && ret/100 == 2 && !seDlg.CallSelfBye {
					ackReq := sgsip.SGSIPMessage{}
					if sgsip.SGSIPParseMessage(sack, &ackReq) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to parse ack message for call-self bye\n%+v\n\n", sack)
						return SIPExerErrSIPMessageFormat
					}
					if cliops.callduration > 0 {
						time.Sleep(time.Millisecond * time.Duration(cliops.callduration))
					}
					if sgsip.SGSIPACKToByeString(&ackReq, &smsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build sip bye message\n")
						return SIPExerErrSIPMessageToString
					}
					if lret := SIPExerDialogSetLastRequest(seDlg, smsg); lret < 0 {
						return lret
					}
					wmsg = []byte(smsg)
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", smsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					if seDlg.ProtoId == sgsip.ProtoUDP {
						seDlg.TimeoutStep = cliops.timert1
						seDlg.TimeoutVal = seDlg.TimeoutStep
						transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
						seDlg.Resend = true
					} else {
						seDlg.Resend = false
						seDlg.State = SIPExerDialogEarly
					}
					SIPExerSetWriteTimeout(seDlg)
					ret1 = SIPExerSendBytes(seDlg, wmsg)
					if ret1 < 0 {
						return ret
					}
					seDlg.CallSelfBye = true
				}
				if ret/100 == 2 {
					if seDlg.State == SIPExerDialogAnswered {
						seDlg.State = SIPExerDialogConfirmed
					}
				}
				time.Sleep(200 * time.Millisecond)
				if cliops.callself && ret >= 200 && ret < 300 {
					// In call-self mode keep the loop alive after INVITE 2xx so we can
					// complete the BYE transaction instead of returning immediately.
					if seDlg.ProtoId != sgsip.ProtoUDP {
						seDlg.Resend = false
						seDlg.State = SIPExerDialogEarly
					}
					seDlg.RecvBuf = make([]byte, cliops.buffersize)
					continue
				}
			}
			if cliops.subscribesession && ret >= 200 && ret < 300 {
				if sessionEnd.IsZero() {
					sessionEnd = time.Now().Add(time.Duration(cliops.sessionwait) * time.Millisecond)
				}
				// refreshes and re-subscribes share the window started by the first 2xx
				seDlg.SessionWait = int(time.Until(sessionEnd).Milliseconds())
				resubscribing = false
			}
			if seDlg.SessionWait > 0 && ret >= 200 && ret < 300 &&
				(cliops.invite || cliops.register || cliops.subscribesession) {
				swLeft := 0
				if cliops.subscribesession {
					var hv string
					sgsip.SGSIPMessageHeaderGet(seDlg.LastResponse, "Expires", &hv)
					// refresh at 90% of the granted expires while the session wait lasts
					if exp, err := strconv.Atoi(hv); err == nil && exp > 0 && exp*900 < seDlg.SessionWait {
						swLeft = seDlg.SessionWait - exp*900
						seDlg.SessionWait = exp * 900
					}
				}
				if seDlg.RTP != nil {
					seDlg.RTPRet = SIPExerRTPStart(seDlg)
				}
				if seDlg.RTPRet == SIPExerRetOK {
					SIPExerSessionWaitAndRead(seDlg)
				}
				SIPExerRTPClose(seDlg)
				smsg = ""
				seDlg.SessionWait = swLeft
				if cliops.register {
					sgsip.SGSIPMessageViaUpdate(seDlg.FirstRequest)
					sgsip.SGSIPMessageCSeqUpdate(seDlg.FirstRequest, 1)
					sgsip.SGSIPMessageHeaderSet(seDlg.FirstRequest, "Expires", "0")
					if sgsip.SGSIPMessageToString(seDlg.FirstRequest, &smsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build sip unregister message\n")
						return SIPExerErrSIPMessageToString
					}
				} else if cliops.invite {
					if seDlg.State == SIPExerDialogTerminated {
						// dialog terminated
						SIPExerPrintf(SIPExerLogInfo, "dialog terminated\n")
						if seDlg.RTPRet < 0 {
							return seDlg.RTPRet
						}
						return ret
					}
					if sgsip.SGSIPACKToByeString(seDlg.AckRequest, &smsg) != sgsip.SGSIPRetOK {
						SIPExerPrintf(SIPExerLogError, "failed to build sip bye message\n")
						return SIPExerErrSIPMessageToString
					}
					if lret := SIPExerDialogSetLastRequest(seDlg, smsg); lret < 0 {
						return lret
					}
				} else if cliops.subscribesession {
					if swLeft == 0 {
						// subscribe-session mode ends after waiting for NOTIFY handling
						return ret
					}
					if lret := SIPExerSubscribeRefresh(seDlg, &smsg); lret < 0 {
						return lret
					}
				}
				if len(smsg) > 0 {
					// send the new message
					wmsg = []byte(smsg)
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", smsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					if seDlg.ProtoId == sgsip.ProtoUDP {
						seDlg.TimeoutStep = cliops.timert1
						seDlg.TimeoutVal = seDlg.TimeoutStep
						transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
						seDlg.Resend = true
					}
					seDlg.SkipAuth = false
					seDlg.RecvBuf = make([]byte, cliops.buffersize)
					continue
				}
			}
			if ret >= 300 {
				if (ret == 401) || (ret == 407) {
					if seDlg.SkipAuth {
						return ret
					}
					if len(seDlg.AuthPassword) == 0 && len(cliops.akakey) == 0 {
						return ret
					}
					// authentication - send the new message
					wmsg = []byte(smsg)
					SIPExerPrintf(SIPExerLogInfo, "sending to %s %s: [[---", seDlg.Proto, seDlg.TargetAddr)
					SIPExerMessagePrint("\n\n", smsg, "\n")
					SIPExerPrintf(SIPExerLogInfo, "---]]\n\n")
					if seDlg.ProtoId == sgsip.ProtoUDP {
						seDlg.TimeoutStep = cliops.timert1
						seDlg.TimeoutVal = seDlg.TimeoutStep
						transactionDeadline = time.Now().Add(time.Millisecond * time.Duration(cliops.timeout))
						seDlg.Resend = true
					}
					seDlg.SkipAuth = true
					seDlg.RecvBuf = make([]byte, cliops.buffersize)
					seDlg.State = SIPExerDialogStarted
					continue
				}
				if resubscribe(ret) {
					continue
				}
			}
			if seDlg.RTPRet < 0 {
				return seDlg.RTPRet
			}
			return ret
		}
		break
	}

	SIPExerPrintf(SIPExerLogInfo, "packet-received: from=%s bytes=%d data=[[---", seDlg.RecvAddr, seDlg.RecvN)
	SIPExerMessagePrint("\n\n", string(seDlg.RecvBuf[:seDlg.RecvN]), "\n")
	SIPExerPrintf(SIPExerLogInfo, "---]]\n")
	return SIPExerRetOK
}

func SIPExerSendUDP(dstSockAddr sgsip.SGSIPSocketAddress, tplstr string, tplfields map[string]any, tchan chan int) {
	var seDlg SIPExerDialog = SIPExerDialog{}
	ret := SIPExerInitUDPDialog(dstSockAddr, &seDlg)
	if ret != SIPExerRetOK {
		tchan <- ret
		return
	}
	defer SIPExerDialogCloseConn(&seDlg)
	ret = SIPExerDialogLoop(tplstr, tplfields, &seDlg)
	tchan <- ret
}

func SIPExerDialogResetForRequest(seDlg *SIPExerDialog) {
	SIPExerInDialogSocketRestore(seDlg)
	seDlg.InDialogDNSReq = nil
	seDlg.State = SIPExerDialogInit
	seDlg.Method = ""
	seDlg.MethodId = 0
	seDlg.LocalCSeq = 0
	seDlg.FirstRequest = nil
	seDlg.LastRequest = nil
	seDlg.AckRequest = nil
	seDlg.LastResponse = nil
	seDlg.RecvBuf = nil
	seDlg.RecvN = 0
	seDlg.RecvRest = ""
	seDlg.TimeoutStep = cliops.timert1
	seDlg.TimeoutVal = seDlg.TimeoutStep
	seDlg.Resend = (seDlg.ProtoId == sgsip.ProtoUDP)
	seDlg.SkipAuth = false
	seDlg.CallSelfBye = false
}

func SIPExerDialogCloseConn(seDlg *SIPExerDialog) {
	if seDlg == nil {
		return
	}
	if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.SharedUDP != nil {
		SIPExerSharedRelease(seDlg)
		return
	}
	if seDlg.ProtoId == sgsip.ProtoUDP && seDlg.ConnUDP != nil && seDlg.ConnUDP.Conn != nil {
		SIPExerInDialogSocketRestore(seDlg)
		seDlg.ConnUDP.Conn.Close()
		return
	}
	if seDlg.ProtoId == sgsip.ProtoTCP && seDlg.ConnTCP != nil && seDlg.ConnTCP.Conn != nil {
		seDlg.ConnTCP.Conn.Close()
		return
	}
	if seDlg.ProtoId == sgsip.ProtoTLS && seDlg.ConnTLS != nil && seDlg.ConnTLS.Conn != nil {
		seDlg.ConnTLS.Conn.Close()
		return
	}
	if (seDlg.ProtoId == sgsip.ProtoWS || seDlg.ProtoId == sgsip.ProtoWSS) && seDlg.ConnWSS != nil && seDlg.ConnWSS.Conn != nil {
		seDlg.ConnWSS.Conn.Close()
		return
	}
}

func SIPExerInitDialog(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, seDlg *SIPExerDialog) int {
	if dstSockAddr.ProtoId == sgsip.ProtoUDP {
		return SIPExerInitUDPDialog(dstSockAddr, seDlg)
	}
	if dstSockAddr.ProtoId == sgsip.ProtoTCP {
		return SIPExerInitTCPDialog(dstSockAddr, seDlg)
	}
	if dstSockAddr.ProtoId == sgsip.ProtoTLS {
		return SIPExerInitTLSDialog(dstSockAddr, seDlg)
	}
	if dstSockAddr.ProtoId == sgsip.ProtoWS || dstSockAddr.ProtoId == sgsip.ProtoWSS {
		return SIPExerInitWSXDialog(dstSockAddr, wsurlp, seDlg)
	}
	return SIPExerErrProtocolUnsuported
}

func SIPExerInitUDPDialog(dstSockAddr sgsip.SGSIPSocketAddress, seDlg *SIPExerDialog) int {
	var err error

	seDlg.Proto = "udp"
	seDlg.ProtoId = sgsip.ProtoUDP
	seDlg.AType = dstSockAddr.AType
	seDlg.ConnUDP = new(SIPExerConnUDP)

	strAFProto := "udp"
	if dstSockAddr.AType == sgsip.AFIPv4 {
		strAFProto = "udp4"
	} else if dstSockAddr.AType == sgsip.AFIPv6 {
		strAFProto = "udp6"
	} else {
		if cliops.af == sgsip.AFIPv4 {
			strAFProto = "udp4"
		} else if cliops.af == sgsip.AFIPv6 {
			strAFProto = "udp6"
		}
	}
	if len(cliops.localaddress) > 0 {
		seDlg.ConnUDP.SrcAddr, err = net.ResolveUDPAddr(strAFProto, cliops.localaddress)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrResolveSrcUDPAddr
		}
	}
	seDlg.ConnUDP.DstAddr, err = net.ResolveUDPAddr(strAFProto, dstSockAddr.Addr+":"+dstSockAddr.Port)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrResolveDstUDPAddr
	}
	if cliops.udpsockets > 0 {
		var su *SIPExerSharedUDP
		su, err = SIPExerSharedUDPGet(strAFProto, seDlg.ConnUDP.SrcAddr)
		if err == nil {
			seDlg.SharedUDP = su
			seDlg.SharedRecv = make(chan SIPExerSharedPacket, 64)
			seDlg.ConnUDP.Conn = su.Conn
		}
	} else if cliops.connectudp {
		seDlg.ConnUDP.Conn, err = net.DialUDP(strAFProto, seDlg.ConnUDP.SrcAddr, seDlg.ConnUDP.DstAddr)
	} else {
		seDlg.ConnUDP.Conn, err = net.ListenUDP(strAFProto, seDlg.ConnUDP.SrcAddr)
	}
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrUDPSocket
	}

	// get local address
	lAddr := seDlg.ConnUDP.Conn.LocalAddr().String()
	if strings.HasPrefix(lAddr, "0.0.0.0:") ||
		strings.HasPrefix(lAddr, "[::]:") {
		// try a connect-udp to learn local ip
		var conn1 *net.UDPConn
		conn1, err = net.DialUDP(strAFProto, nil, seDlg.ConnUDP.DstAddr)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v (proto: %v - local: %v - remote: %v)\n", err, strAFProto, lAddr, seDlg.ConnUDP.DstAddr)
			SIPExerDialogCloseConn(seDlg)
			return SIPExerErrUDPDial
		}
		lAddr1 := conn1.LocalAddr().String()
		lIdx0 := strings.LastIndex(lAddr, ":")
		lIdx1 := strings.LastIndex(lAddr1, ":")
		lAddr = lAddr1[:lIdx1] + lAddr[lIdx0:]
		conn1.Close()
	}

	seDlg.LocalAddr = lAddr
	seDlg.TargetAddr = seDlg.ConnUDP.DstAddr.String()
	seDlg.TargetHostPort = dstSockAddr.Addr + ":" + dstSockAddr.Port
	seDlg.TargetAFProto = strAFProto
	seDlg.InitConnUDP = seDlg.ConnUDP.Conn
	seDlg.RecvAddr = seDlg.TargetAddr
	SIPExerDialogResetForRequest(seDlg)
	return SIPExerRetOK
}

func SIPExerInitTCPDialog(dstSockAddr sgsip.SGSIPSocketAddress, seDlg *SIPExerDialog) int {
	var err error

	seDlg.Proto = "tcp"
	seDlg.ProtoId = sgsip.ProtoTCP
	seDlg.AType = dstSockAddr.AType
	seDlg.ConnTCP = new(SIPExerConnTCP)

	strAFProto := "tcp"
	if dstSockAddr.AType == sgsip.AFIPv4 {
		strAFProto = "tcp4"
	} else if dstSockAddr.AType == sgsip.AFIPv6 {
		strAFProto = "tcp6"
	} else {
		if cliops.af == sgsip.AFIPv4 {
			strAFProto = "tcp4"
		} else if cliops.af == sgsip.AFIPv6 {
			strAFProto = "tcp6"
		}
	}
	if len(cliops.localaddress) > 0 {
		seDlg.ConnTCP.SrcAddr, err = net.ResolveTCPAddr(strAFProto, cliops.localaddress)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrResolveSrcTCPAddr
		}
	}
	seDlg.ConnTCP.DstAddr, err = net.ResolveTCPAddr(strAFProto, dstSockAddr.Addr+":"+dstSockAddr.Port)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrResolveDstTCPAddr
	}

	if cliops.timeoutconnect > 0 {
		netDialer := net.Dialer{
			LocalAddr: seDlg.ConnTCP.SrcAddr,
			Timeout:   time.Millisecond * time.Duration(cliops.timeoutconnect),
		}
		var conn net.Conn
		conn, err = netDialer.Dial(strAFProto, dstSockAddr.Addr+":"+dstSockAddr.Port)
		if err == nil {
			seDlg.ConnTCP.Conn, _ = conn.(*net.TCPConn)
		}
	} else {
		seDlg.ConnTCP.Conn, err = net.DialTCP(strAFProto, seDlg.ConnTCP.SrcAddr, seDlg.ConnTCP.DstAddr)
	}
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrTCPDial
	}

	seDlg.LocalAddr = seDlg.ConnTCP.Conn.LocalAddr().String()
	seDlg.TargetAddr = seDlg.ConnTCP.Conn.RemoteAddr().String()
	seDlg.RecvAddr = seDlg.TargetAddr
	SIPExerDialogResetForRequest(seDlg)
	seDlg.TimeoutStep = cliops.timeout
	seDlg.TimeoutVal = seDlg.TimeoutStep
	return SIPExerRetOK
}

func SIPExerInitTLSDialog(dstSockAddr sgsip.SGSIPSocketAddress, seDlg *SIPExerDialog) int {
	var err error

	seDlg.Proto = "tls"
	seDlg.ProtoId = sgsip.ProtoTLS
	seDlg.AType = dstSockAddr.AType
	seDlg.ConnTLS = new(SIPExerConnTLS)

	strAFProto := "tcp"
	if dstSockAddr.AType == sgsip.AFIPv4 {
		strAFProto = "tcp4"
	} else if dstSockAddr.AType == sgsip.AFIPv6 {
		strAFProto = "tcp6"
	} else {
		if cliops.af == sgsip.AFIPv4 {
			strAFProto = "tcp4"
		} else if cliops.af == sgsip.AFIPv6 {
			strAFProto = "tcp6"
		}
	}
	var tlc tls.Config
	if len(cliops.tlscertificate) > 0 && len(cliops.tlskey) > 0 {
		var tlscert tls.Certificate
		tlscert, err = tls.LoadX509KeyPair(cliops.tlscertificate, cliops.tlskey)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrTLSReadCertificates
		}
		tlc = tls.Config{Certificates: []tls.Certificate{tlscert}, InsecureSkipVerify: false}
	} else {
		tlc = tls.Config{
			InsecureSkipVerify: false,
		}
	}
	if cliops.tlsinsecure {
		tlc.InsecureSkipVerify = true
	}

	netDialer := net.Dialer{}
	if len(cliops.localaddress) > 0 {
		netDialer.LocalAddr, err = net.ResolveTCPAddr(strAFProto, cliops.localaddress)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrResolveSrcTCPAddr
		}
	}
	if cliops.timeoutconnect > 0 {
		netDialer.Timeout = time.Millisecond * time.Duration(cliops.timeoutconnect)
	}
	seDlg.ConnTLS.Conn, err = tls.DialWithDialer(&netDialer, strAFProto,
		dstSockAddr.Addr+":"+dstSockAddr.Port, &tlc)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrTLSDial
	}

	state := seDlg.ConnTLS.Conn.ConnectionState()
	if cliops.rftlsinfo {
		SIPExerRecordTLSInfo(state)
	}
	if cliops.verbosity >= SIPExerLogDebug {
		SIPExerPrintln(SIPExerLogDebug, "client: ", seDlg.ConnTLS.Conn.LocalAddr(), "connected to: ", seDlg.ConnTLS.Conn.RemoteAddr())
		for _, v := range state.PeerCertificates {
			SIPExerPrintln(SIPExerLogDebug, fmt.Sprint(x509.MarshalPKIXPublicKey(v.PublicKey)))
			SIPExerPrintln(SIPExerLogDebug, v.Subject)
		}
		SIPExerPrintln(SIPExerLogDebug, "client: handshake: ", state.HandshakeComplete)
		SIPExerPrintln(SIPExerLogDebug, "client: mutual: ", state.NegotiatedProtocolIsMutual)
	}

	seDlg.LocalAddr = seDlg.ConnTLS.Conn.LocalAddr().String()
	seDlg.TargetAddr = seDlg.ConnTLS.Conn.RemoteAddr().String()
	seDlg.RecvAddr = seDlg.TargetAddr
	SIPExerDialogResetForRequest(seDlg)
	seDlg.TimeoutStep = cliops.timeout
	seDlg.TimeoutVal = seDlg.TimeoutStep
	return SIPExerRetOK
}

func SIPExerInitWSXDialog(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, seDlg *SIPExerDialog) int {
	var err error
	var wsorgp *url.URL = nil

	seDlg.Proto = dstSockAddr.Proto
	seDlg.ProtoId = dstSockAddr.ProtoId
	seDlg.AType = dstSockAddr.AType
	seDlg.ConnWSS = new(SIPExerConnWSS)

	if wsurlp == nil {
		SIPExerPrintf(SIPExerLogError, "nil ws url\n")
		return SIPExerErrWSDial
	}

	wsorgp, err = url.Parse(cliops.wsorigin)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error parsing origin url: %v\n", err)
		return SIPExerErrWSOrigin
	}

	var tlc *tls.Config = nil
	tlcv := tls.Config{
		InsecureSkipVerify: false,
	}
	var tlscert tls.Certificate
	if seDlg.ProtoId == sgsip.ProtoWSS {
		if len(cliops.tlscertificate) > 0 && len(cliops.tlskey) > 0 {
			tlscert, err = tls.LoadX509KeyPair(cliops.tlscertificate, cliops.tlskey)
			if err != nil {
				SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
				return SIPExerErrTLSReadCertificates
			}
			tlcv.Certificates = []tls.Certificate{tlscert}
		}
		if cliops.tlsinsecure {
			tlcv.InsecureSkipVerify = true
		}
		tlc = &tlcv
	}

	netDialer := net.Dialer{}
	if len(cliops.localaddress) > 0 {
		strAFProto := "tcp"
		if dstSockAddr.AType == sgsip.AFIPv4 {
			strAFProto = "tcp4"
		} else if dstSockAddr.AType == sgsip.AFIPv6 {
			strAFProto = "tcp6"
		}
		netDialer.LocalAddr, err = net.ResolveTCPAddr(strAFProto, cliops.localaddress)
		if err != nil {
			SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
			return SIPExerErrResolveSrcTCPAddr
		}
	}
	if cliops.timeoutconnect > 0 {
		netDialer.Timeout = time.Millisecond * time.Duration(cliops.timeoutconnect)
	}
	wsConfig := &websocket.Config{
		Location:  wsurlp,
		Origin:    wsorgp,
		Protocol:  []string{cliops.wsproto},
		Version:   13,
		TlsConfig: tlc,
		Dialer:    &netDialer,
		Header:    http.Header{"User-Agent": {"sipexer v" + sipexerVersion}},
	}
	if cliops.rftlsinfo && seDlg.ProtoId == sgsip.ProtoWSS {
		authority := wsurlp.Host
		if _, _, splitErr := net.SplitHostPort(authority); splitErr != nil {
			authority = net.JoinHostPort(wsurlp.Hostname(), "443")
		}
		var tlsConn *tls.Conn
		tlsConn, err = tls.DialWithDialer(&netDialer, "tcp", authority, tlc)
		if err == nil {
			SIPExerRecordTLSInfo(tlsConn.ConnectionState())
			seDlg.ConnWSS.Conn, err = websocket.NewClient(wsConfig, tlsConn)
			if err != nil {
				tlsConn.Close()
			}
		}
	} else {
		seDlg.ConnWSS.Conn, err = websocket.DialConfig(wsConfig)
	}
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "error: %v\n", err)
		return SIPExerErrWSDial
	}

	laddr := seDlg.ConnWSS.Conn.LocalAddr().String()
	if strings.HasPrefix(laddr, "https://") {
		laddr = strings.TrimPrefix(laddr, "https://")
	} else if strings.HasPrefix(laddr, "http://") {
		laddr = strings.TrimPrefix(laddr, "http://")
	}
	colPos := strings.LastIndex(laddr, ":")
	if colPos == -1 {
		laddr = laddr + ":" + strconv.Itoa(mathrand.Intn(40000)+20000)
	}

	seDlg.LocalAddr = laddr
	seDlg.TargetAddr = seDlg.ConnWSS.Conn.RemoteAddr().String()
	seDlg.RecvAddr = seDlg.TargetAddr
	SIPExerDialogResetForRequest(seDlg)
	seDlg.TimeoutStep = cliops.timeout
	seDlg.TimeoutVal = seDlg.TimeoutStep
	return SIPExerRetOK
}

func SIPExerSendTCP(dstSockAddr sgsip.SGSIPSocketAddress, tplstr string, tplfields map[string]any, tchan chan int) {
	var seDlg SIPExerDialog = SIPExerDialog{}
	ret := SIPExerInitTCPDialog(dstSockAddr, &seDlg)
	if ret != SIPExerRetOK {
		tchan <- ret
		return
	}
	defer SIPExerDialogCloseConn(&seDlg)
	ret = SIPExerDialogLoop(tplstr, tplfields, &seDlg)
	tchan <- ret
}

func SIPExerSendTLS(dstSockAddr sgsip.SGSIPSocketAddress, tplstr string, tplfields map[string]any, tchan chan int) {
	var seDlg SIPExerDialog = SIPExerDialog{}
	ret := SIPExerInitTLSDialog(dstSockAddr, &seDlg)
	if ret != SIPExerRetOK {
		tchan <- ret
		return
	}
	defer SIPExerDialogCloseConn(&seDlg)
	ret = SIPExerDialogLoop(tplstr, tplfields, &seDlg)
	tchan <- ret
}

func SIPExerSendWSX(dstSockAddr sgsip.SGSIPSocketAddress, wsurlp *url.URL, tplstr string, tplfields map[string]any, tchan chan int) {
	var seDlg SIPExerDialog = SIPExerDialog{}
	ret := SIPExerInitWSXDialog(dstSockAddr, wsurlp, &seDlg)
	if ret != SIPExerRetOK {
		tchan <- ret
		return
	}
	defer SIPExerDialogCloseConn(&seDlg)
	ret = SIPExerDialogLoop(tplstr, tplfields, &seDlg)
	tchan <- ret
}

// SIPExerRandAlphaString - return random alphabetic string
func SIPExerRandAlphaString(olen int) string {
	var letters = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")

	b := make([]rune, olen)
	for i := range b {
		b[i] = letters[mathrand.Intn(len(letters))]
	}
	return string(b)
}

// SIPExerRandAlphaNumString - return random alpha-numeric string
func SIPExerRandAlphaNumString(olen int) string {
	var letters = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")

	b := make([]rune, olen)
	for i := range b {
		b[i] = letters[mathrand.Intn(len(letters))]
	}
	return string(b)
}

// SIPExerRandNumString - return random numeric string
func SIPExerRandNumString(olen int) string {
	var letters = []rune("0123456789")

	b := make([]rune, olen)
	for i := range b {
		b[i] = letters[mathrand.Intn(len(letters))]
	}
	return string(b)
}

// SIPExerRandHexString - return random hexa string
func SIPExerRandHexString(olen int) string {
	var letters = []rune("0123456789ABCDEF")

	b := make([]rune, olen)
	for i := range b {
		b[i] = letters[mathrand.Intn(len(letters))]
	}
	return string(b)
}

func SIPExerMessagePrint(prefix string, smsg string, suffix string) {
	if cliops.verbosity < SIPExerLogInfo {
		return
	}
	if !cliops.colormessage {
		fmt.Printf("%s%s%s", prefix, smsg, suffix)
		return
	}

	var msgObj sgsip.SGSIPMessage = sgsip.SGSIPMessage{}
	if sgsip.SGSIPParseMessage(smsg, &msgObj) != sgsip.SGSIPRetOK {
		fmt.Printf("%s%s%s%s%s", prefix, SIPExerLogLColorRed, smsg, SIPExerLogLColorReset, suffix)
		return
	}

	fmt.Printf("%s", prefix)
	if msgObj.FLine.MType == sgsip.FLineRequest {
		fmt.Printf("%s%s%s %s%s %s%s%s\r\n", SIPExerLogLColorBold, SIPExerLogLColorCyan,
			msgObj.FLine.Method, SIPExerLogLColorPurple, msgObj.FLine.URI,
			SIPExerLogLColorGreen, msgObj.FLine.Proto, SIPExerLogLColorReset)
	} else {
		fmt.Printf("%s%s%s %s%s %s%s%s\r\n", SIPExerLogLColorBold, SIPExerLogLColorCyan,
			msgObj.FLine.Proto, SIPExerLogLColorPurple, msgObj.FLine.CodeVal,
			SIPExerLogLColorGreen, msgObj.FLine.Reason, SIPExerLogLColorReset)
	}
	for _, h := range msgObj.Headers {
		fmt.Printf("%s: %s\r\n", h.Name, h.Body)
	}
	fmt.Printf("\r\n")

	if msgObj.Body.ContentLen > 0 {
		fmt.Printf("%s", msgObj.Body.Content)
	}
	fmt.Printf("%s", suffix)
}

// RTP (plain RTP/AVP over UDP) audio streaming after the INVITE is answered

const (
	SIPExerRTPLawLinear = -1
	SIPExerRTPLawPCMU   = 0
	SIPExerRTPLawPCMA   = 8
	SIPExerRTPPtime     = 20
	SIPExerRTPSamples   = 160
	SIPExerRTPMaxToneMS = 60 * 60 * 1000
)

// SIPExerRTPAudio keeps 8000 Hz mono audio, as G.711 data or linear samples
type SIPExerRTPAudio struct {
	Law     int
	G711    []byte
	Samples []int16
}

type SIPExerRTPInfo struct {
	LocalAddress    string `json:"localAddress"`
	RemoteAddress   string `json:"remoteAddress"`
	PayloadType     int    `json:"payloadType"`
	PacketsSent     int    `json:"packetsSent"`
	BytesSent       int    `json:"bytesSent"`
	PacketsReceived int    `json:"packetsReceived"`
	BytesReceived   int    `json:"bytesReceived"`
	FirstSent       string `json:"firstSent,omitempty"`
	FirstReceived   string `json:"firstReceived,omitempty"`
}

type SIPExerRTPSession struct {
	Conn     *net.UDPConn
	Info     SIPExerRTPInfo
	Started  bool
	SendErr  error
	stop     chan struct{}
	sendDone chan struct{}
	recvDone chan struct{}
}

type SIPExerRTPMedia struct {
	Addr   string
	Port   int
	Proto  string
	PTs    []int
	RTPMap map[int]string
}

var sipexerRTPAudio *SIPExerRTPAudio = nil
var sipexerLastRTPInfo atomic.Pointer[SIPExerRTPInfo]

func SIPExerResetRTPInfo() {
	sipexerLastRTPInfo.Store(nil)
}

func SIPExerRTPConvertHint(name string) string {
	return fmt.Sprintf("convert it to 8000 Hz mono 16-bit PCM with:\n    ffmpeg -i %s -ar 8000 -ac 1 -c:a pcm_s16le out.wav\n    sox %s -r 8000 -c 1 -b 16 out.wav", name, name)
}

// SIPExerRTPLoadAudio loads the audio source given by the rtp cli options
func SIPExerRTPLoadAudio() (*SIPExerRTPAudio, error) {
	if len(cliops.rtpfile) > 0 && len(cliops.rtptone) > 0 {
		return nil, fmt.Errorf("rtp-file and rtp-tone cannot be used at the same time")
	}
	if len(cliops.rtptone) > 0 {
		return SIPExerRTPTone(cliops.rtptone)
	}
	if len(cliops.rtpfile) == 0 {
		return nil, nil
	}
	data, err := os.ReadFile(cliops.rtpfile)
	if err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(cliops.rtpfile))
	if ext == ".wav" || bytes.HasPrefix(data, []byte("RIFF")) {
		return SIPExerRTPParseWAV(data, cliops.rtpfile)
	}
	// raw G.711 file - the law is given by rtp-file-law or by the file extension
	lawName := strings.ToLower(cliops.rtpfilelaw)
	if len(lawName) == 0 {
		lawName = strings.TrimPrefix(ext, ".")
	}
	law := SIPExerRTPLawPCMA
	if lawName == "pcmu" || lawName == "ulaw" {
		law = SIPExerRTPLawPCMU
	} else if lawName != "pcma" && lawName != "alaw" {
		return nil, fmt.Errorf("unknown G.711 law of raw file %s - use a .ulaw/.pcmu or .alaw/.pcma extension or -rtp-file-law pcmu|pcma", cliops.rtpfile)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("no audio data in %s", cliops.rtpfile)
	}
	return &SIPExerRTPAudio{Law: law, G711: data}, nil
}

// SIPExerRTPParseWAV accepts 8000 Hz mono WAV with 16-bit PCM or G.711 data
func SIPExerRTPParseWAV(data []byte, name string) (*SIPExerRTPAudio, error) {
	var format, channels, width uint16
	var rate uint32
	var samples []byte = nil
	if len(data) < 12 || string(data[0:4]) != "RIFF" || string(data[8:12]) != "WAVE" {
		return nil, fmt.Errorf("%s is not a WAV file", name)
	}
	for pos := 12; pos+8 <= len(data); {
		id := string(data[pos : pos+4])
		size := int(binary.LittleEndian.Uint32(data[pos+4 : pos+8]))
		pos += 8
		if size < 0 || size > len(data)-pos {
			size = len(data) - pos
		}
		if id == "fmt " && size >= 16 {
			format = binary.LittleEndian.Uint16(data[pos:])
			channels = binary.LittleEndian.Uint16(data[pos+2:])
			rate = binary.LittleEndian.Uint32(data[pos+4:])
			width = binary.LittleEndian.Uint16(data[pos+14:])
		} else if id == "data" {
			samples = data[pos : pos+size]
		}
		pos += size + size%2
	}
	if format == 0 || len(samples) == 0 {
		return nil, fmt.Errorf("%s has no audio format or data", name)
	}
	if channels != 1 || rate != 8000 {
		return nil, fmt.Errorf("%s has %d channel(s) at %d Hz, RTP needs 8000 Hz mono - %s", name, channels, rate, SIPExerRTPConvertHint(name))
	}
	if format == 1 && width == 16 {
		pcm := make([]int16, len(samples)/2)
		for i := range pcm {
			pcm[i] = int16(binary.LittleEndian.Uint16(samples[2*i:]))
		}
		return &SIPExerRTPAudio{Law: SIPExerRTPLawLinear, Samples: pcm}, nil
	} else if format == 7 && width == 8 {
		return &SIPExerRTPAudio{Law: SIPExerRTPLawPCMU, G711: samples}, nil
	} else if format == 6 && width == 8 {
		return &SIPExerRTPAudio{Law: SIPExerRTPLawPCMA, G711: samples}, nil
	}
	return nil, fmt.Errorf("%s has an unsupported encoding (format %d, %d bits) - %s", name, format, width, SIPExerRTPConvertHint(name))
}

// SIPExerRTPTone builds a sine tone from 'frequency[:duration]' (Hz, ms)
func SIPExerRTPTone(spec string) (*SIPExerRTPAudio, error) {
	var err error
	freq, duration := 1000, 5000
	fstr, dstr, _ := strings.Cut(spec, ":")
	if len(fstr) > 0 {
		freq, err = strconv.Atoi(fstr)
	}
	if err == nil && len(dstr) > 0 {
		duration, err = strconv.Atoi(dstr)
	}
	if err != nil || freq <= 0 || freq >= 4000 || duration <= 0 || duration > SIPExerRTPMaxToneMS {
		return nil, fmt.Errorf("invalid rtp-tone value: %s (use frequency[:duration], 1..3999 Hz, 1..%d ms)", spec, SIPExerRTPMaxToneMS)
	}
	pcm := make([]int16, duration*8)
	for i := range pcm {
		pcm[i] = int16(10000 * math.Sin(2*math.Pi*float64(freq)*float64(i)/8000))
	}
	return &SIPExerRTPAudio{Law: SIPExerRTPLawLinear, Samples: pcm}, nil
}

func SIPExerLinearToULaw(sample int16) byte {
	sign := byte(0)
	val := int(sample)
	if val < 0 {
		sign = 0x80
		val = -val
	}
	if val > 32635 {
		val = 32635
	}
	val += 0x84
	exp := bits.Len(uint(val)) - 8
	return ^(sign | byte(exp<<4) | byte((val>>(exp+3))&0x0F))
}

func SIPExerULawToLinear(uval byte) int16 {
	uval = ^uval
	t := ((int(uval&0x0F) << 3) + 0x84) << ((uval & 0x70) >> 4)
	if uval&0x80 != 0 {
		return int16(0x84 - t)
	}
	return int16(t - 0x84)
}

func SIPExerLinearToALaw(sample int16) byte {
	mask := byte(0xD5)
	val := int(sample) >> 3
	if val < 0 {
		mask = 0x55
		val = -val - 1
	}
	seg, shift := 0, 1
	if val > 0x1F {
		seg = bits.Len(uint(val)) - 5
		shift = seg
	}
	return (byte(seg<<4) | byte((val>>shift)&0x0F)) ^ mask
}

func SIPExerALawToLinear(aval byte) int16 {
	aval ^= 0x55
	t := int(aval&0x0F) << 4
	seg := int(aval&0x70) >> 4
	if seg == 0 {
		t += 8
	} else {
		t = (t + 0x108) << (seg - 1)
	}
	if aval&0x80 != 0 {
		return int16(t)
	}
	return int16(-t)
}

// SIPExerRTPEncodeAudio returns the audio as G.711 data with the given law
func SIPExerRTPEncodeAudio(audio *SIPExerRTPAudio, law int) []byte {
	if audio.Law == law {
		return audio.G711
	}
	n := len(audio.Samples)
	if audio.Law != SIPExerRTPLawLinear {
		n = len(audio.G711)
	}
	out := make([]byte, n)
	for i := range out {
		var sample int16
		if audio.Law == SIPExerRTPLawPCMU {
			sample = SIPExerULawToLinear(audio.G711[i])
		} else if audio.Law == SIPExerRTPLawPCMA {
			sample = SIPExerALawToLinear(audio.G711[i])
		} else {
			sample = audio.Samples[i]
		}
		if law == SIPExerRTPLawPCMU {
			out[i] = SIPExerLinearToULaw(sample)
		} else {
			out[i] = SIPExerLinearToALaw(sample)
		}
	}
	return out
}

// SIPExerRTPPacketCount returns the number of 20ms packets to send for the audio
func SIPExerRTPPacketCount(audio *SIPExerRTPAudio) int {
	n := len(audio.Samples)
	if audio.Law != SIPExerRTPLawLinear {
		n = len(audio.G711)
	}
	npkts := (n + SIPExerRTPSamples - 1) / SIPExerRTPSamples
	if cliops.rtpduration > 0 && npkts > cliops.rtpduration/SIPExerRTPPtime {
		npkts = cliops.rtpduration / SIPExerRTPPtime
	}
	return npkts
}

func SIPExerRTPPacket(pt int, marker bool, seq uint16, ts uint32, ssrc uint32, payload []byte) []byte {
	pkt := make([]byte, 12, 12+len(payload))
	pkt[0] = 0x80
	pkt[1] = byte(pt & 0x7F)
	if marker {
		pkt[1] |= 0x80
	}
	binary.BigEndian.PutUint16(pkt[2:], seq)
	binary.BigEndian.PutUint32(pkt[4:], ts)
	binary.BigEndian.PutUint32(pkt[8:], ssrc)
	return append(pkt, payload...)
}

// SIPExerRTPParseSDP returns the first audio stream of the SDP body
func SIPExerRTPParseSDP(sdp string) (SIPExerRTPMedia, error) {
	media := SIPExerRTPMedia{RTPMap: make(map[int]string)}
	section := ""
	for _, line := range strings.Split(sdp, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "m=") {
			if section == "audio" {
				break
			}
			section = "other"
			fields := strings.Fields(line[2:])
			if len(fields) >= 3 && fields[0] == "audio" {
				section = "audio"
				media.Port, _ = strconv.Atoi(fields[1])
				media.Proto = fields[2]
				for _, f := range fields[3:] {
					if pt, err := strconv.Atoi(f); err == nil {
						media.PTs = append(media.PTs, pt)
					}
				}
			}
		} else if strings.HasPrefix(line, "c=") && section != "other" {
			if fields := strings.Fields(line[2:]); len(fields) >= 3 {
				media.Addr = strings.SplitN(fields[2], "/", 2)[0]
			}
		} else if strings.HasPrefix(line, "a=rtpmap:") && section == "audio" {
			ptstr, enc, _ := strings.Cut(line[9:], " ")
			if pt, err := strconv.Atoi(ptstr); err == nil {
				media.RTPMap[pt] = strings.ToLower(strings.TrimSpace(enc))
			}
		}
	}
	if section != "audio" {
		return media, fmt.Errorf("no audio stream in SDP")
	}
	return media, nil
}

func SIPExerRTPG711Law(encoding string) (int, bool) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(encoding)), "/")
	if len(parts) < 2 || len(parts) > 3 || parts[1] != "8000" || (len(parts) == 3 && parts[2] != "1") {
		return 0, false
	}
	if parts[0] == "pcmu" {
		return SIPExerRTPLawPCMU, true
	}
	if parts[0] == "pcma" {
		return SIPExerRTPLawPCMA, true
	}
	return 0, false
}

// SIPExerRTPSelectPayload returns the first supported PCMU or PCMA payload type of the stream
func SIPExerRTPSelectPayload(media *SIPExerRTPMedia) (int, int, bool) {
	for _, pt := range media.PTs {
		if pt < 0 || pt > 127 {
			continue
		}
		enc, ok := media.RTPMap[pt]
		if ok {
			if law, supported := SIPExerRTPG711Law(enc); supported {
				return pt, law, true
			}
			continue
		}
		if pt == SIPExerRTPLawPCMU || pt == SIPExerRTPLawPCMA {
			return pt, pt, true
		}
	}
	return 0, 0, false
}

func SIPExerRTPCheckMedia(media *SIPExerRTPMedia, answer bool) error {
	if !strings.EqualFold(media.Proto, "RTP/AVP") {
		return fmt.Errorf("media protocol %s is not supported, only plain RTP/AVP (no SRTP, DTLS or ICE)", media.Proto)
	}
	if media.Port <= 0 || media.Port > 65535 {
		return fmt.Errorf("audio stream without a valid port")
	}
	if _, _, ok := SIPExerRTPSelectPayload(media); !ok {
		return fmt.Errorf("audio stream without PCMU or PCMA payload type")
	}
	if answer {
		if ip := net.ParseIP(media.Addr); len(media.Addr) == 0 || (ip != nil && ip.IsUnspecified()) {
			return fmt.Errorf("audio stream without a connection address")
		}
	}
	return nil
}

// SIPExerRTPOpen binds the RTP socket on the port of the SDP offer
func SIPExerRTPOpen(seDlg *SIPExerDialog) int {
	offer, err := SIPExerRTPParseSDP(seDlg.FirstRequest.Body.Content)
	if err == nil {
		err = SIPExerRTPCheckMedia(&offer, false)
	}
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "rtp: invalid SDP offer - %v\n", err)
		return SIPExerErrRTPOffer
	}
	lAddr := &net.UDPAddr{Port: offer.Port}
	if host, _, err1 := net.SplitHostPort(seDlg.LocalAddr); err1 == nil {
		lAddr.IP = net.ParseIP(host)
	}
	conn, err := net.ListenUDP("udp", lAddr)
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "rtp: failed to open socket - %v\n", err)
		return SIPExerErrRTPOffer
	}
	seDlg.RTP = &SIPExerRTPSession{Conn: conn, stop: make(chan struct{})}
	seDlg.RTP.Info.LocalAddress = conn.LocalAddr().String()
	return SIPExerRetOK
}

// SIPExerRTPStart sends the audio to the address of the SDP answer, from the same socket
func SIPExerRTPStart(seDlg *SIPExerDialog) int {
	rtpS := seDlg.RTP
	answer, err := SIPExerRTPParseSDP(seDlg.LastResponse.Body.Content)
	if err == nil {
		err = SIPExerRTPCheckMedia(&answer, true)
	}
	var rAddr *net.UDPAddr
	if err == nil {
		rAddr, err = net.ResolveUDPAddr("udp", net.JoinHostPort(answer.Addr, strconv.Itoa(answer.Port)))
	}
	if err != nil {
		SIPExerPrintf(SIPExerLogError, "rtp: invalid SDP answer - %v\n", err)
		return SIPExerErrRTPAnswer
	}
	pt, law, _ := SIPExerRTPSelectPayload(&answer)
	rtpS.Info.RemoteAddress = rAddr.String()
	rtpS.Info.PayloadType = pt
	rtpS.Started = true
	rtpS.sendDone = make(chan struct{})
	rtpS.recvDone = make(chan struct{})
	npkts := SIPExerRTPPacketCount(sipexerRTPAudio)
	SIPExerPrintf(SIPExerLogInfo, "rtp: sending %d packets with payload type %d from %s to %s\n",
		npkts, pt, rtpS.Info.LocalAddress, rtpS.Info.RemoteAddress)
	go SIPExerRTPReceive(rtpS)
	go SIPExerRTPSend(rtpS, rAddr, pt, law, SIPExerRTPEncodeAudio(sipexerRTPAudio, law), npkts)
	return SIPExerRetOK
}

func SIPExerRTPTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

func SIPExerRTPSend(rtpS *SIPExerRTPSession, rAddr *net.UDPAddr, pt int, law int, payload []byte, npkts int) {
	defer close(rtpS.sendDone)
	silence := byte(0xFF)
	if law == SIPExerRTPLawPCMA {
		silence = 0xD5
	}
	seq := uint16(mathrand.Intn(0x10000))
	ts := mathrand.Uint32()
	ssrc := mathrand.Uint32()
	chunk := make([]byte, SIPExerRTPSamples)
	tStart := time.Now()
	for i := 0; i < npkts; i++ {
		if i > 0 {
			select {
			case <-rtpS.stop:
				return
			case <-time.After(time.Until(tStart.Add(time.Duration(i*SIPExerRTPPtime) * time.Millisecond))):
			}
		}
		n := copy(chunk, payload[i*SIPExerRTPSamples:])
		for j := n; j < len(chunk); j++ {
			chunk[j] = silence
		}
		pkt := SIPExerRTPPacket(pt, i == 0, seq+uint16(i), ts+uint32(i*SIPExerRTPSamples), ssrc, chunk)
		if _, err := rtpS.Conn.WriteToUDP(pkt, rAddr); err != nil {
			rtpS.SendErr = err
			SIPExerPrintf(SIPExerLogError, "rtp: failed to send - %v\n", err)
			return
		}
		if i == 0 {
			rtpS.Info.FirstSent = SIPExerRTPTime(time.Now())
		}
		rtpS.Info.PacketsSent++
		rtpS.Info.BytesSent += len(chunk)
	}
}

func SIPExerRTPReceive(rtpS *SIPExerRTPSession) {
	defer close(rtpS.recvDone)
	buf := make([]byte, 2048)
	for {
		n, _, err := rtpS.Conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		hlen := 12 + 4*int(buf[0]&0x0F)
		if n < hlen || buf[0]>>6 != 2 || (buf[1]&0x7F >= 72 && buf[1]&0x7F <= 76) {
			// skip non-RTP and multiplexed RTCP packets
			continue
		}
		if rtpS.Info.PacketsReceived == 0 {
			rtpS.Info.FirstReceived = SIPExerRTPTime(time.Now())
		}
		rtpS.Info.PacketsReceived++
		rtpS.Info.BytesReceived += n - hlen
	}
}

// SIPExerRTPClose stops sending and receiving, then records the statistics
func SIPExerRTPClose(seDlg *SIPExerDialog) {
	rtpS := seDlg.RTP
	if rtpS == nil {
		return
	}
	seDlg.RTP = nil
	close(rtpS.stop)
	if rtpS.Started {
		<-rtpS.sendDone
		if rtpS.SendErr != nil && seDlg.RTPRet == SIPExerRetOK {
			seDlg.RTPRet = SIPExerErrRTPSend
		}
	}
	rtpS.Conn.Close()
	if !rtpS.Started {
		return
	}
	<-rtpS.recvDone
	info := rtpS.Info
	sipexerLastRTPInfo.Store(&info)
	SIPExerPrintf(SIPExerLogInfo, "rtp: sent %d packets (%d bytes), received %d packets (%d bytes)\n",
		info.PacketsSent, info.BytesSent, info.PacketsReceived, info.BytesReceived)
}
