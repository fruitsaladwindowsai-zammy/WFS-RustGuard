/// Generate sandboxed `GM_*` polyfills for injected userscripts.
pub fn build_gm_polyfills(script_id: &str, grants: &[String], bridge_token: &str) -> String {
    if grants.iter().all(|g| g == "none") {
        return String::new();
    }

    let safe_id = script_id.replace('\'', "\\'");
    let safe_tok = bridge_token.replace('\'', "\\'");

    format!(
        r#"(function(){{
const _rgId='{safe_id}';
const _rgTok='{safe_tok}';
const _rgPrefix='__rg_gm__'+_rgId+':';
window.GM_addStyle=function(css){{try{{const s=document.createElement('style');s.textContent=css;(document.head||document.documentElement).appendChild(s);return s;}}catch(_){{return null;}}}};
window.GM_getValue=function(k,defVal){{try{{const v=localStorage.getItem(_rgPrefix+k);return v===null?defVal:JSON.parse(v);}}catch(_){{return defVal;}}}};
window.GM_setValue=function(k,v){{try{{localStorage.setItem(_rgPrefix+k,JSON.stringify(v));}}catch(_){{}}}};
window.GM_deleteValue=function(k){{try{{localStorage.removeItem(_rgPrefix+k);}}catch(_){{}}}};
window.GM_xmlhttpRequest=function(details){{
  try{{
    fetch('/__rg_gm__/'+_rgTok,{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{url:details.url,method:details.method||'GET',headers:details.headers||{{}},data:details.data||null}})}})
      .then(r=>r.text().then(t=>details.onload&&details.onload({{status:r.status,responseText:t}})))
      .catch(e=>details.onerror&&details.onerror(e));
  }}catch(e){{details.onerror&&details.onerror(e);}}
}};
window.GM={{addStyle:window.GM_addStyle,getValue:(k,d)=>Promise.resolve(window.GM_getValue(k,d)),setValue:(k,v)=>Promise.resolve(window.GM_setValue(k,v)),deleteValue:(k)=>Promise.resolve(window.GM_deleteValue(k)),xmlHttpRequest:window.GM_xmlhttpRequest}};
}})();"#,
        safe_id = safe_id,
        safe_tok = safe_tok
    )
}
