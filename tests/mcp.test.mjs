import test from "node:test";
import assert from "node:assert/strict";
import {decodeMcpRequest,decodeStandardRequest,negotiateVersion,STANDARD_MCP_VERSIONS,MCP_VERSION,isWriteTool,requiredConfirm,READ_TOOLS,WRITE_TOOLS} from "../src/mcp/protocol.mjs";
const headers={"Content-Type":"application/json","MCP-Protocol-Version":MCP_VERSION,"Mcp-Method":"tools/call","Mcp-Name":"nathan_status"};
const request=new Request("https://auth.example.com/mcp",{method:"POST",headers});
const msg={jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"nathan_status",arguments:{},_meta:{
  "io.modelcontextprotocol/protocolVersion":MCP_VERSION,"io.modelcontextprotocol/clientCapabilities":{}}}};
test("accepts stateless 2026 MCP calls",()=>assert.equal(decodeMcpRequest(request,msg).method,"tools/call"));
test("rejects MCP request without exact method header",()=>assert.throws(()=>decodeMcpRequest(request,{...msg,method:"tools/list"})));
test("rejects unsupported/absent meta",()=>assert.throws(()=>decodeMcpRequest(request,{...msg,params:{name:"nathan_status"}})));
test("rejects spoofed tool name in header",()=>assert.throws(()=>decodeMcpRequest(request,{...msg,params:{...msg.params,name:"nathan_clients_list"}})));
test("reads are not writes",()=>assert.ok(READ_TOOLS.every(t=>!isWriteTool(t.name))));
test("explicit confirmation includes operation target",()=> {
  assert.equal(requiredConfirm("nathan_app_set_enabled",{enabled:true,id:"dashboard"}),"CONFIRM ENABLE dashboard");
  assert.equal(requiredConfirm("nathan_client_set_disabled",{disabled:true,clientId:"app"}),"CONFIRM DISABLE app");
});
test("tool schemas all have object input",()=>assert.ok([...READ_TOOLS,...WRITE_TOOLS].every(t=>t.inputSchema.type==="object")));

// NATH-68: standard Streamable HTTP (2025-06-18 / 2025-11-25).
const std=(body,version="2025-11-25",extra={})=>decodeStandardRequest(new Request("https://auth.example.com/mcp",{method:"POST",
  headers:{"Content-Type":"application/json",...(version?{"MCP-Protocol-Version":version}:{}),...extra}}),body);
test("standard versions: newest first, negotiation answers the client's or the newest",()=>{
  assert.deepEqual([...STANDARD_MCP_VERSIONS],["2025-11-25","2025-06-18"]);
  assert.equal(negotiateVersion("2025-06-18"),"2025-06-18");
  assert.equal(negotiateVersion("2025-03-26"),"2025-11-25");
  assert.equal(negotiateVersion(MCP_VERSION),"2025-11-25");
});
test("initialize needs no version header and negotiates from params",()=>{
  const init={jsonrpc:"2.0",id:0,method:"initialize",params:{protocolVersion:"2025-06-18",capabilities:{},clientInfo:{name:"t3",version:"1"}}};
  assert.deepEqual(std(init,null),{kind:"request",message:init,version:"2025-06-18"});
  assert.equal(std({...init,params:{...init.params,protocolVersion:"1999-01-01"}},null).version,"2025-11-25");
  assert.throws(()=>std({...init,params:{}},null),/protocolVersion/);
  assert.throws(()=>std({jsonrpc:"2.0",method:"initialize",params:init.params},null),/id/);
});
test("later messages need a supported version header",()=>{
  for(const v of [null,"2025-03-26","2024-11-05",MCP_VERSION,"x"])
    assert.throws(()=>std({jsonrpc:"2.0",id:1,method:"tools/list"},v),/version/,String(v));
  assert.equal(std({jsonrpc:"2.0",id:1,method:"tools/list"},"2025-06-18").kind,"request");
});
test("notifications and responses are recognised; batches, bad ids and bad params are not",()=>{
  assert.equal(std({jsonrpc:"2.0",method:"notifications/initialized"}).kind,"notification");
  assert.equal(std({jsonrpc:"2.0",id:"a",result:{}}).kind,"response");
  for(const bad of [[{jsonrpc:"2.0",id:1,method:"ping"}],{jsonrpc:"1.0",id:1,method:"ping"},{jsonrpc:"2.0",id:null,method:"ping"},
    {jsonrpc:"2.0",id:1.5,method:"ping"},{jsonrpc:"2.0",id:1,method:"ping",params:[1]},{jsonrpc:"2.0",id:1},{jsonrpc:"2.0",id:1,method:""}])
    assert.throws(()=>std(bad),Error,JSON.stringify(bad));
  assert.throws(()=>decodeStandardRequest(new Request("https://auth.example.com/mcp",{method:"POST",headers:{"Content-Type":"text/plain","MCP-Protocol-Version":"2025-11-25"}}),
    {jsonrpc:"2.0",id:1,method:"ping"}),/Content-Type/);
});
