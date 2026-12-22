#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { join,resolve } from "node:path";
import { createHash } from "node:crypto";
import { identityMigrationNames } from "./lib/identity-migrations.mjs";
import { MAX_RELEASE_FILES } from "../src/installer/release-limits.mjs";

const dir=resolve("installer/public/release");
const manifest=JSON.parse(await readFile(join(dir,"manifest.json"),"utf8"));

if(manifest.version!==1||!Array.isArray(manifest.files)||manifest.files.length<5||manifest.files.length>MAX_RELEASE_FILES)
  throw Error("Release manifest missing or invalid");
if(!manifest.files.some(f=>f.name===manifest.worker.mainModule&&f.type==="module"))
  throw Error("Main Worker module not packaged");
let total=0;
for(const file of manifest.files){
  if(!/^(modules|migrations)\/[A-Za-z0-9_./-]+$/.test(file.path)||
     file.path.includes("..")||file.path.includes("//"))throw Error("Invalid asset path");
  const bytes=await readFile(join(dir,file.path));
  const hash=createHash("sha256").update(bytes).digest("hex");
  if(hash!==file.sha256||bytes.length!==file.size)throw Error("Release file integrity mismatch: "+file.name);
  total+=bytes.length;
}
const migrations=manifest.files.filter(file=>file.type==="migration");
const directory=resolve("migrations");
const expected=await identityMigrationNames(directory);
if(migrations.length!==expected.length)throw Error("Release migration inventory mismatch");
for(const name of expected){
  const bytes=await readFile(join(directory,name));
  const hash=createHash("sha256").update(bytes).digest("hex");
  if(!migrations.some(file=>file.name===name&&file.path==="migrations/"+name&&file.sha256===hash))
    throw Error("Missing or out-of-date identity migration: "+name);
}
if(total>20*1024*1024)throw Error("Oversize installer payload");
console.log("Verified Nathan release "+manifest.release+" with "+manifest.files.length+" assets ("+total+" bytes)");
