//! `paketlab-wasm`: tarayıcı Web Worker'ı için `wasm-bindgen` API'si.

use paketlab_core::CaptureSession;
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Tarayıcıda çalışan paket yakalama analiz oturumu.
#[wasm_bindgen]
pub struct PaketLabSession {
    inner: CaptureSession,
}

impl Default for PaketLabSession {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl PaketLabSession {
    /// Yeni boş yakalama oturumu başlatır.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: CaptureSession::new(),
        }
    }

    /// Dosya parçasını artımlı olarak besler ve ilerleme özetini döner.
    ///
    /// # Errors
    /// Geçersiz veya bozuk PCAP/PCAPNG verisi.
    #[wasm_bindgen]
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<JsValue, JsValue> {
        let progress = self
            .inner
            .push_chunk(chunk)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        to_js(&progress)
    }

    /// Dosya aktarımını sonlandırır ve bekleyen TCP segmentlerini birleştirir.
    ///
    /// # Errors
    /// Dosya boş veya kesikse.
    #[wasm_bindgen]
    pub fn finish(&mut self) -> Result<JsValue, JsValue> {
        let progress = self
            .inner
            .finish()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        to_js(&progress)
    }

    /// Sayfalı paket listesi döner (`offset`, `limit`).
    ///
    /// # Errors
    /// Serileştirme hatası.
    #[wasm_bindgen]
    pub fn get_packets(&self, offset: usize, limit: usize) -> Result<JsValue, JsValue> {
        let page = self.inner.get_packets(offset, limit);
        to_js(&page)
    }

    /// 1-tabanlı paket numarasına göre katman ağacını ve ham baytları döner.
    ///
    /// # Errors
    /// Paket bulunamazsa veya serileştirme hatası oluşursa.
    #[wasm_bindgen]
    pub fn get_packet_detail(&self, number: u32) -> Result<JsValue, JsValue> {
        let detail = self
            .inner
            .get_packet_detail(u64::from(number))
            .ok_or_else(|| JsValue::from_str("paket bulunamadı"))?;
        to_js(&detail)
    }

    /// Display filter ifadesini uygular (boş metin filtreyi temizler).
    ///
    /// # Errors
    /// Serileştirme hatası.
    #[wasm_bindgen]
    pub fn set_filter(&mut self, expr: &str) -> Result<JsValue, JsValue> {
        let res = self.inner.set_filter(expr);
        to_js(&res)
    }

    /// Display filter ifadesini uygulamadan doğrular.
    ///
    /// # Errors
    /// Serileştirme hatası.
    #[wasm_bindgen]
    pub fn validate_filter(&self, expr: &str) -> Result<JsValue, JsValue> {
        #[derive(Serialize)]
        struct ValidationDto {
            valid: bool,
            error: Option<String>,
            error_start: Option<usize>,
            error_end: Option<usize>,
        }
        let dto = match self.inner.validate_filter(expr) {
            Ok(()) => ValidationDto {
                valid: true,
                error: None,
                error_start: None,
                error_end: None,
            },
            Err(e) => ValidationDto {
                valid: false,
                error: Some(e.msg),
                error_start: Some(e.span.start),
                error_end: Some(e.span.end),
            },
        };
        to_js(&dto)
    }

    /// Tüm TCP konuşmalarını (akış tablosu) döner.
    ///
    /// # Errors
    /// Serileştirme hatası.
    #[wasm_bindgen]
    pub fn get_tcp_streams(&self) -> Result<JsValue, JsValue> {
        let streams = self.inner.get_tcp_streams();
        to_js(&streams)
    }

    /// Belirli bir TCP akışının birleştirilmiş içeriğini (Follow TCP Stream) döner.
    ///
    /// # Errors
    /// Akış bulunamazsa veya serileştirme hatası oluşursa.
    #[wasm_bindgen]
    pub fn follow_tcp_stream(&self, stream_id: u32) -> Result<JsValue, JsValue> {
        let detail = self
            .inner
            .follow_tcp_stream(stream_id)
            .ok_or_else(|| JsValue::from_str("TCP akışı bulunamadı"))?;
        to_js(&detail)
    }

    /// Protokol hiyerarşisi ve en çok konuşanlar istatistiklerini döner.
    ///
    /// # Errors
    /// Serileştirme hatası.
    #[wasm_bindgen]
    pub fn get_stats(&self) -> Result<JsValue, JsValue> {
        let stats = self.inner.get_stats();
        to_js(&stats)
    }
}

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(value).map_err(|e| JsValue::from_str(&e.to_string()))
}
