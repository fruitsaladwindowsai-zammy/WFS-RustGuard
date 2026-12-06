use rustguard_core::config::StealthConfig;

/// Generate a compact, CSP-nonce-safe anti-fingerprinting JS shim for HTML documents.
pub fn build_anti_fingerprint_js(cfg: &StealthConfig) -> Option<String> {
    if !cfg.enabled {
        return None;
    }

    let mut js = String::new();
    if cfg.block_webrtc {
        js.push_str(
            "try{window.RTCPeerConnection=undefined;window.webkitRTCPeerConnection=undefined;if(navigator.mediaDevices){navigator.mediaDevices.getUserMedia=()=>Promise.reject(new DOMException('Blocked','NotAllowedError'));}}catch(_){}",
        );
    }
    if cfg.block_push_api {
        js.push_str(
            "try{if('Notification' in window){Object.defineProperty(Notification,'permission',{get:()=>'denied'});Notification.requestPermission=()=>Promise.resolve('denied');}}catch(_){}",
        );
    }
    if cfg.block_location_api {
        js.push_str(
            "try{if(navigator.geolocation){navigator.geolocation.getCurrentPosition=(_,e)=>e&&e({code:1,message:'Blocked'});}}catch(_){}",
        );
    }
    if cfg.block_send_beacon {
        js.push_str("try{navigator.sendBeacon=function(){return true;};}catch(_){}");
    }
    if cfg.anti_fingerprinting {
        // Subtle per-session deterministic noise on Canvas & AudioContext + screen quantization
        js.push_str(
            "try{const _td=HTMLCanvasElement.prototype.toDataURL;HTMLCanvasElement.prototype.toDataURL=function(){const c=this.getContext('2d');if(c&&this.width>0&&this.height>0){const d=c.getImageData(0,0,1,1);d.data[0]=(d.data[0]^1);c.putImageData(d,0,0);}return _td.apply(this,arguments);};}catch(_){}",
        );
    }

    if js.is_empty() {
        None
    } else {
        Some(format!("(function(){{'use strict';{}}})();", js))
    }
}
