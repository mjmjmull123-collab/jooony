package main

import (
	"os/exec"
	"strings"
	"testing"
)

// v1.1.3: Step 4 contract — Exit fwd_port listening is GOOD, idle is neutral,
// and neither ever blocks Next. Exit tunnel_port busy and Entry fwd_port busy do block.
func TestV113Step4PortVerdict(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	start := strings.Index(pageHTML, "function s5PortVerdict(o){")
	end := strings.Index(pageHTML, "\nfunction checkPorts(){")
	if start < 0 || end < 0 || end <= start {
		t.Fatal("s5PortVerdict not found in pageHTML")
	}
	fn := pageHTML[start:end]
	script := `
var verdict = ` + fn + `
function states(v){ return v.rows.map(function(r){ return r.side+":"+r.port+":"+r.state; }).sort().join(","); }
// 1) Exit fwd_port listening (3x-ui inbound) must be ready and NOT block.
var v = verdict({side:"exit", tunPort:"8443", fwdList:["2340"],
  local:[{port:"8443",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2340":true}, conflicts:[]});
if (v.blocking.length) throw new Error("exit fwd listening blocked: "+v.blocking);
if (states(v).indexOf("exit:2340:ready") < 0) throw new Error("expected ready row: "+states(v));
// 2) Exit fwd_port idle must be neutral (yellow), still not block.
v = verdict({side:"exit", tunPort:"8443", fwdList:["2340"],
  local:[{port:"8443",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2340":false}, conflicts:[]});
if (v.blocking.length) throw new Error("exit fwd idle blocked: "+v.blocking);
if (states(v).indexOf("exit:2340:empty") < 0) throw new Error("expected empty row: "+states(v));
// 3) Exit tunnel_port busy blocks.
v = verdict({side:"exit", tunPort:"8443", fwdList:["2340"],
  local:[{port:"8443",proto:"tcp",free:false}],
  exitListening:{"8443":true,"2340":true}, conflicts:[]});
if (!v.blocking.some(function(b){ return b.indexOf("8443") >= 0; })) throw new Error("busy tunnel port did not block");
// 4) Entry fwd_port free + Exit fwd ready = no block.
v = verdict({side:"entry", tunPort:"8443", fwdList:["2340"],
  local:[{port:"2340",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2340":true}, entryListening:null, conflicts:[]});
if (v.blocking.length) throw new Error("entry free wrongly blocked: "+v.blocking);
// 5) Entry fwd_port used by another service blocks.
v = verdict({side:"entry", tunPort:"8443", fwdList:["2340"],
  local:[{port:"2340",proto:"tcp",free:false}],
  exitListening:{"8443":false,"2340":true}, conflicts:[]});
if (!v.blocking.some(function(b){ return b.indexOf("2340") >= 0; })) throw new Error("entry busy fwd did not block");
// 6) Remote Entry listen=true blocks.
v = verdict({side:"exit", tunPort:"8443", fwdList:["2340"],
  local:[{port:"8443",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2340":true}, entryListening:{"2340":true}, conflicts:[]});
if (!v.blocking.some(function(b){ return b.indexOf("entry 2340") >= 0; })) throw new Error("remote entry busy did not block");
// 7) Tunnel conflicts block.
v = verdict({side:"exit", tunPort:"8443", fwdList:["2340"],
  local:[{port:"8443",proto:"tcp",free:true}],
  exitListening:{"8443":false,"2340":true}, conflicts:["port 8443 already used by tunnel X"]});
if (v.blocking.length !== 1) throw new Error("conflict not surfaced");
console.log("PASS");
`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("node check failed: %v\n%s", err, out)
	}
}
