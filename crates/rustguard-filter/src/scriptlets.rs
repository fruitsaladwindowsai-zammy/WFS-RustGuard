use crate::cosmetic::domain_list_matches;
use crate::parser::ExtendedRule;

/// Compile matching scriptlets for `host` into a self-contained CSP-nonce-safe JS snippet.
/// Supports core AdGuard & uBlock Origin scriptlets for extensionless video/YouTube & anti-adblock blocking.
pub fn build_scriptlet_bundle(extended_rules: &[ExtendedRule], host: &str) -> Option<String> {
    let mut calls = Vec::new();
    let mut exceptions = Vec::new();

    for r in extended_rules {
        if let ExtendedRule::Scriptlet {
            domain,
            name,
            args,
            is_exception,
        } = r
        {
            if domain_list_matches(domain, host) {
                if *is_exception {
                    exceptions.push(name.clone());
                } else {
                    calls.push((name.clone(), args.clone()));
                }
            }
        }
    }

    calls.retain(|(name, _)| !exceptions.contains(name));
    if calls.is_empty() {
        return None;
    }

    let mut js = String::from("(function(){'use strict';");
    for (name, args) in calls {
        if let Some(snippet) = render_scriptlet(&name, &args) {
            js.push_str(&snippet);
        }
    }
    js.push_str("})();");
    Some(js)
}

/// Render a single scriptlet call into safe inline JavaScript.
pub fn render_scriptlet(name: &str, args: &[String]) -> Option<String> {
    let clean = name.trim_end_matches(".js");
    let arg0 = args.first().map(|s| escape_js(s)).unwrap_or_default();
    let arg1 = args.get(1).map(|s| escape_js(s)).unwrap_or_default();

    match clean {
        "abort-on-property-read" | "aopr" => Some(format!(
            "try{{Object.defineProperty(window,'{0}',{{get:function(){{throw new ReferenceError('rg-abort');}},set:function(){{}}}});}}catch(_){{}}",
            arg0
        )),
        "abort-on-property-write" | "aopw" => Some(format!(
            "try{{Object.defineProperty(window,'{0}',{{set:function(){{throw new ReferenceError('rg-abort');}}}});}}catch(_){{}}",
            arg0
        )),
        "set-constant" | "set" => {
            let val_js = match arg1.as_str() {
                "undefined" => "undefined".to_string(),
                "false" => "false".to_string(),
                "true" => "true".to_string(),
                "null" => "null".to_string(),
                "emptyObj" => "{}".to_string(),
                "emptyArr" => "[]".to_string(),
                "noopFunc" => "function(){}".to_string(),
                "trueFunc" => "function(){return true;}".to_string(),
                "falseFunc" => "function(){return false;}".to_string(),
                "0" => "0".to_string(),
                "1" => "1".to_string(),
                _ => format!("'{}'", arg1),
            };
            Some(format!(
                "try{{Object.defineProperty(window,'{0}',{{value:{1},writable:false,configurable:true}});}}catch(_){{}}",
                arg0, val_js
            ))
        }
        "json-prune" => Some(format!(
            "try{{const _op=JSON.parse;JSON.parse=function(t,r){{const o=_op.call(this,t,r);if(o&&typeof o==='object'){{const p='{0}'.split('.');let cur=o;for(let i=0;i<p.length-1;i++){{if(!cur[p[i]])return o;cur=cur[p[i]];}}delete cur[p[p.length-1]];}}return o;}};}}catch(_){{}}",
            arg0
        )),
        "nowebrtc" => Some(
            "try{window.RTCPeerConnection=undefined;window.webkitRTCPeerConnection=undefined;}catch(_){}".to_string()
        ),
        "remove-attr" | "ra" => Some(format!(
            "try{{document.addEventListener('DOMContentLoaded',()=>document.querySelectorAll('[{0}]').forEach(e=>e.removeAttribute('{0}')));}}catch(_){{}}",
            arg0
        )),
        _ => None,
    }
}

fn escape_js(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scriptlet_rendering() {
        let js = render_scriptlet("json-prune", &["playerResponse.adPlacements".to_string()])
            .expect("rendered");
        assert!(js.contains("JSON.parse"));
        assert!(js.contains("playerResponse.adPlacements"));
    }
}
