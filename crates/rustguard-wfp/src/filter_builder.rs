#![allow(clippy::field_reassign_with_default)]

use std::net::{Ipv4Addr, Ipv6Addr};
use windows::core::{GUID, PWSTR};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_PORT,
    FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT,
    FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_MATCH_TYPE, FWP_UINT16, FWP_UINT32,
    FWP_UINT8, FWP_VALUE0,
};

/// Safe owned container holding backing buffers for a `FWPM_FILTER0` until `FwpmFilterAdd0` returns.
// `Vec<Box<T>>` is required for address stability of raw pointers stored inside `conditions`.
#[allow(clippy::vec_box)]
pub struct BuiltFilter {
    _name_w: Vec<u16>,
    _desc_w: Vec<u16>,
    _blobs: Vec<Vec<u8>>,
    _byte_blobs: Vec<Box<FWP_BYTE_BLOB>>,
    _v6_addrs: Vec<Box<FWP_BYTE_ARRAY16>>,
    _conditions: Vec<FWPM_FILTER_CONDITION0>,
    _provider_key: Box<GUID>,
    /// Populated Win32 `FWPM_FILTER0` struct borrowing the owned fields above.
    pub raw: FWPM_FILTER0,
}

/// Builder for safe WFP filters with deterministic owned memory lifetimes.
#[allow(clippy::vec_box)]
pub struct FilterSpecBuilder {
    name: String,
    description: String,
    filter_key: GUID,
    provider_key: GUID,
    layer_key: GUID,
    sublayer_key: GUID,
    weight_u8: Option<u8>,
    permit: bool,
    blobs: Vec<Vec<u8>>,
    byte_blobs: Vec<Box<FWP_BYTE_BLOB>>,
    v6_addrs: Vec<Box<FWP_BYTE_ARRAY16>>,
    conditions: Vec<FWPM_FILTER_CONDITION0>,
}

impl FilterSpecBuilder {
    /// Start building a new WFP filter.
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        filter_key: GUID,
        provider_key: GUID,
        layer_key: GUID,
        sublayer_key: GUID,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            filter_key,
            provider_key,
            layer_key,
            sublayer_key,
            weight_u8: None,
            permit: true,
            blobs: Vec::new(),
            byte_blobs: Vec::new(),
            v6_addrs: Vec::new(),
            conditions: Vec::new(),
        }
    }

    /// Set action to permit or block.
    pub fn permit(mut self, allow: bool) -> Self {
        self.permit = allow;
        self
    }

    /// Set static 8-bit filter weight (`0..=15`).
    pub fn weight(mut self, w: u8) -> Self {
        self.weight_u8 = Some(w);
        self
    }

    /// Match IP protocol (`6` = TCP, `17` = UDP).
    pub fn match_protocol(mut self, proto: u8) -> Self {
        let mut val = FWP_CONDITION_VALUE0::default();
        val.r#type = FWP_UINT8;
        val.Anonymous.uint8 = proto;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
        self
    }

    /// Match remote port.
    pub fn match_remote_port(mut self, port: u16) -> Self {
        self.push_u16(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, port);
        self
    }

    /// Match local port.
    pub fn match_local_port(mut self, port: u16) -> Self {
        self.push_u16(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, port);
        self
    }

    /// Match remote IPv4 address.
    pub fn match_remote_ipv4(mut self, addr: Ipv4Addr) -> Self {
        let mut val = FWP_CONDITION_VALUE0::default();
        val.r#type = FWP_UINT32;
        val.Anonymous.uint32 = u32::from_be_bytes(addr.octets());
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
        self
    }

    /// Match remote IPv6 address.
    pub fn match_remote_ipv6(mut self, addr: Ipv6Addr) -> Self {
        let boxed = Box::new(FWP_BYTE_ARRAY16 {
            byteArray16: addr.octets(),
        });
        let ptr: *mut FWP_BYTE_ARRAY16 =
            &*boxed as *const FWP_BYTE_ARRAY16 as *mut FWP_BYTE_ARRAY16;
        let mut val = FWP_CONDITION_VALUE0::default();
        val.r#type = FWP_BYTE_ARRAY16_TYPE;
        val.Anonymous.byteArray16 = ptr;
        self.v6_addrs.push(boxed);
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: val,
        });
        self
    }

    /// Match `ALE_APP_ID` blob (NT device path UTF-16 bytes from `FwpmGetAppIdFromFileName0` or raw blob).
    pub fn match_app_id_blob(
        mut self,
        match_type: FWP_MATCH_TYPE,
        mut blob_bytes: Vec<u8>,
    ) -> Self {
        let boxed_blob = Box::new(FWP_BYTE_BLOB {
            size: blob_bytes.len() as u32,
            data: blob_bytes.as_mut_ptr(),
        });
        let ptr: *mut FWP_BYTE_BLOB = &*boxed_blob as *const FWP_BYTE_BLOB as *mut FWP_BYTE_BLOB;
        let mut val = FWP_CONDITION_VALUE0::default();
        val.r#type = FWP_BYTE_BLOB_TYPE;
        val.Anonymous.byteBlob = ptr;
        self.blobs.push(blob_bytes);
        self.byte_blobs.push(boxed_blob);
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: match_type,
            conditionValue: val,
        });
        self
    }

    fn push_u16(&mut self, field_key: GUID, match_type: FWP_MATCH_TYPE, port: u16) {
        let mut val = FWP_CONDITION_VALUE0::default();
        val.r#type = FWP_UINT16;
        val.Anonymous.uint16 = port;
        self.conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field_key,
            matchType: match_type,
            conditionValue: val,
        });
    }

    /// Materialize the owned `BuiltFilter` ready to pass to `FwpmFilterAdd0`.
    pub fn build(mut self) -> BuiltFilter {
        let mut name_w: Vec<u16> = self.name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut desc_w: Vec<u16> = self
            .description
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut provider_key = Box::new(self.provider_key);

        let mut weight = FWP_VALUE0::default();
        if let Some(w) = self.weight_u8 {
            weight.r#type = FWP_UINT8;
            weight.Anonymous.uint8 = w;
        } else {
            weight.r#type = FWP_EMPTY;
        }

        let num_conds = self.conditions.len() as u32;
        let cond_ptr = if self.conditions.is_empty() {
            std::ptr::null_mut()
        } else {
            self.conditions.as_mut_ptr()
        };

        let raw = FWPM_FILTER0 {
            filterKey: self.filter_key,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            providerKey: (&mut *provider_key) as *mut GUID,
            layerKey: self.layer_key,
            subLayerKey: self.sublayer_key,
            weight,
            numFilterConditions: num_conds,
            filterCondition: cond_ptr,
            action: FWPM_ACTION0 {
                r#type: if self.permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };

        BuiltFilter {
            _name_w: name_w,
            _desc_w: desc_w,
            _blobs: self.blobs,
            _byte_blobs: self.byte_blobs,
            _v6_addrs: self.v6_addrs,
            _conditions: self.conditions,
            _provider_key: provider_key,
            raw,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_LAYER_ALE_AUTH_CONNECT_V4;

    #[test]
    fn test_filter_spec_builder_builds_valid_struct() {
        let g = GUID::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
        let built = FilterSpecBuilder::new(
            "Test Block",
            "Block port 53",
            g,
            g,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            g,
        )
        .permit(false)
        .weight(10)
        .match_protocol(17)
        .match_remote_port(53)
        .build();

        assert_eq!(built.raw.numFilterConditions, 2);
        assert_eq!(built.raw.action.r#type, FWP_ACTION_BLOCK);
    }
}
