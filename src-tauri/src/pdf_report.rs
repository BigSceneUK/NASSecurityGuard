use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use lopdf::content::{Content, Operation};
use lopdf::encryption::crypt_filters::{Aes256CryptFilter, CryptFilter};
use lopdf::encryption::{EncryptionState, EncryptionVersion, Permissions};
use lopdf::{dictionary, Document, Object, ObjectId, Stream};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const PAGE_WIDTH: f32 = 595.0; // A4 width in pt
const PAGE_HEIGHT: f32 = 842.0; // A4 height in pt
const MARGIN_X: f32 = 46.0;
const MARGIN_TOP: f32 = 50.0;
const MARGIN_BOTTOM: f32 = 48.0;
const CONTENT_WIDTH: f32 = PAGE_WIDTH - (MARGIN_X * 2.0);

#[derive(Debug, Deserialize)]
pub struct PdfConnectionInfo {
    pub hostname: String,
    pub dsm_version: String,
    pub uptime: String,
    pub can_sudo: bool,
}

#[derive(Debug, Deserialize)]
pub struct PdfFinding {
    pub severity: String,
    pub category: String,
    pub title: String,
    pub evidence: String,
    pub simple_example: Option<String>,
    pub recommendation: String,
    pub fix_command: Option<String>,
    pub manual_ui_step: Option<String>,
    pub resolved: bool,
    pub fix_summary: Option<String>,
    pub compliance_refs: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct PdfAttackChain {
    pub title: String,
    pub severity: String,
    pub steps: Vec<String>,
    pub impact: String,
}

#[derive(Debug, Deserialize)]
pub struct PdfReportRequest {
    pub password: String,
    pub nas_host: String,
    pub nas_brand: String,
    pub generated_at: String,
    pub risk_score: u32,
    pub risk_level: String,
    pub resolved_count: usize,
    pub connection_info: Option<PdfConnectionInfo>,
    pub findings: Vec<PdfFinding>,
    pub attack_chains: Option<Vec<PdfAttackChain>>,
}

#[derive(Debug, Serialize)]
pub struct ExportPdfResult {
    pub saved: bool,
    pub path: Option<String>,
}

#[derive(Clone, Copy)]
enum FontKind {
    Regular,
    Bold,
    Mono,
}

impl FontKind {
    fn pdf_name(self) -> &'static [u8] {
        match self {
            FontKind::Regular => b"F1",
            FontKind::Bold => b"F2",
            FontKind::Mono => b"F3",
        }
    }

    /// Approximate average character width factor for WinAnsi Type1 fonts.
    fn avg_char_width(self, size: f32) -> f32 {
        match self {
            FontKind::Regular => size * 0.50,
            FontKind::Bold => size * 0.54,
            FontKind::Mono => size * 0.60,
        }
    }
}

struct PdfBuilder {
    pages: Vec<Vec<Operation>>,
    current_ops: Vec<Operation>,
    y: f32,
}

impl PdfBuilder {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            current_ops: Vec::new(),
            y: PAGE_HEIGHT - MARGIN_TOP,
        }
    }

    fn ensure_space(&mut self, needed_height: f32) {
        if self.y - needed_height < MARGIN_BOTTOM {
            self.finish_page();
        }
    }

    fn finish_page(&mut self) {
        if !self.current_ops.is_empty() {
            self.pages.push(std::mem::take(&mut self.current_ops));
        }
        self.y = PAGE_HEIGHT - MARGIN_TOP;
    }

    fn set_fill_rgb(&mut self, r: f32, g: f32, b: f32) {
        self.current_ops
            .push(Operation::new("rg", vec![r.into(), g.into(), b.into()]));
    }

    fn set_stroke_rgb(&mut self, r: f32, g: f32, b: f32) {
        self.current_ops
            .push(Operation::new("RG", vec![r.into(), g.into(), b.into()]));
    }

    fn draw_hr(&mut self, thickness: f32, rgb: (f32, f32, f32)) {
        self.ensure_space(12.0);
        self.set_stroke_rgb(rgb.0, rgb.1, rgb.2);
        self.current_ops
            .push(Operation::new("w", vec![thickness.into()]));
        self.current_ops
            .push(Operation::new("m", vec![MARGIN_X.into(), self.y.into()]));
        self.current_ops.push(Operation::new(
            "l",
            vec![(PAGE_WIDTH - MARGIN_X).into(), self.y.into()],
        ));
        self.current_ops.push(Operation::new("S", vec![]));
        self.y -= 10.0;
    }

    fn draw_rect_filled(&mut self, x: f32, y_top: f32, w: f32, h: f32, rgb: (f32, f32, f32)) {
        self.set_fill_rgb(rgb.0, rgb.1, rgb.2);
        self.current_ops.push(Operation::new(
            "re",
            vec![x.into(), (y_top - h).into(), w.into(), h.into()],
        ));
        self.current_ops.push(Operation::new("f", vec![]));
    }

    fn draw_text_line(
        &mut self,
        x: f32,
        y: f32,
        font: FontKind,
        size: f32,
        rgb: (f32, f32, f32),
        text: &str,
    ) {
        self.set_fill_rgb(rgb.0, rgb.1, rgb.2);
        self.current_ops.push(Operation::new("BT", vec![]));
        self.current_ops.push(Operation::new(
            "Tf",
            vec![Object::Name(font.pdf_name().to_vec()), size.into()],
        ));
        self.current_ops
            .push(Operation::new("Td", vec![x.into(), y.into()]));
        self.current_ops.push(Operation::new(
            "Tj",
            vec![Object::string_literal(sanitize_pdf_text(text))],
        ));
        self.current_ops.push(Operation::new("ET", vec![]));
    }

    fn add_wrapped_text(
        &mut self,
        text: &str,
        font: FontKind,
        size: f32,
        line_height: f32,
        indent: f32,
        rgb: (f32, f32, f32),
    ) {
        let usable_w = (CONTENT_WIDTH - indent).max(80.0);
        let max_chars = ((usable_w / font.avg_char_width(size)).floor() as usize).max(20);
        let lines = wrap_text(text, max_chars);

        for line in lines {
            self.ensure_space(line_height);
            self.draw_text_line(MARGIN_X + indent, self.y, font, size, rgb, &line);
            self.y -= line_height;
        }
    }

    fn add_gap(&mut self, pts: f32) {
        self.y -= pts;
        if self.y < MARGIN_BOTTOM {
            self.finish_page();
        }
    }

    fn build_document(mut self, report_title: &str) -> Result<Document, String> {
        if !self.current_ops.is_empty() {
            self.pages.push(std::mem::take(&mut self.current_ops));
        }
        if self.pages.is_empty() {
            self.pages.push(Vec::new());
        }

        let total_pages = self.pages.len();
        let mut doc = Document::with_version("1.7");
        let pages_id = doc.new_object_id();

        let f1_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica",
            "Encoding" => "WinAnsiEncoding",
        });
        let f2_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Helvetica-Bold",
            "Encoding" => "WinAnsiEncoding",
        });
        let f3_id = doc.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type1",
            "BaseFont" => "Courier",
            "Encoding" => "WinAnsiEncoding",
        });

        let resources_id = doc.add_object(dictionary! {
            "Font" => dictionary! {
                "F1" => f1_id,
                "F2" => f2_id,
                "F3" => f3_id,
            },
        });

        let mut page_ids: Vec<ObjectId> = Vec::with_capacity(total_pages);

        for (idx, mut ops) in self.pages.into_iter().enumerate() {
            // Add standard footer on every page
            let footer = format!(
                "Page {} of {}  |  AES-256 Encrypted Security Report  |  Confidential",
                idx + 1,
                total_pages
            );
            ops.push(Operation::new("rg", vec![0.45f32.into(), 0.48f32.into(), 0.55f32.into()]));
            ops.push(Operation::new("BT", vec![]));
            ops.push(Operation::new(
                "Tf",
                vec![Object::Name(b"F1".to_vec()), 8.5f32.into()],
            ));
            ops.push(Operation::new("Td", vec![MARGIN_X.into(), 26.0f32.into()]));
            ops.push(Operation::new(
                "Tj",
                vec![Object::string_literal(sanitize_pdf_text(&footer))],
            ));
            ops.push(Operation::new("ET", vec![]));

            let content = Content { operations: ops };
            let encoded = content
                .encode()
                .map_err(|e| format!("Failed to encode PDF content stream: {e}"))?;
            let content_id = doc.add_object(Stream::new(dictionary! {}, encoded));

            let page_id = doc.add_object(dictionary! {
                "Type" => "Page",
                "Parent" => pages_id,
                "MediaBox" => vec![0.into(), 0.into(), PAGE_WIDTH.into(), PAGE_HEIGHT.into()],
                "Resources" => resources_id,
                "Contents" => content_id,
            });
            page_ids.push(page_id);
        }

        let kids: Vec<Object> = page_ids.into_iter().map(Object::Reference).collect();
        doc.objects.insert(
            pages_id,
            Object::Dictionary(dictionary! {
                "Type" => "Pages",
                "Kids" => kids,
                "Count" => total_pages as i64,
            }),
        );

        let catalog_id = doc.add_object(dictionary! {
            "Type" => "Catalog",
            "Pages" => pages_id,
        });
        let info_id = doc.add_object(dictionary! {
            "Title" => Object::string_literal(sanitize_pdf_text(report_title)),
            "Creator" => Object::string_literal("NAS Security Guard"),
        });

        doc.trailer.set("Root", catalog_id);
        doc.trailer.set("Info", info_id);
        doc.compress();

        Ok(doc)
    }
}

fn sanitize_pdf_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            '—' | '–' | '−' => out.push('-'),
            '‘' | '’' => out.push('\''),
            '“' | '”' => out.push('"'),
            '•' => out.push('*'),
            '→' => out.push_str("->"),
            '←' => out.push_str("<-"),
            '≥' => out.push_str(">="),
            '≤' => out.push_str("<="),
            c if c.is_ascii() && !c.is_control() => out.push(c),
            c if (c as u32) <= 0xFF && !c.is_control() => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut result = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_end();
        if trimmed.is_empty() {
            result.push(String::new());
            continue;
        }
        let mut current = String::new();
        for word in trimmed.split_whitespace() {
            if current.is_empty() {
                if word.len() > max_chars {
                    for chunk in word.as_bytes().chunks(max_chars) {
                        result.push(String::from_utf8_lossy(chunk).into_owned());
                    }
                } else {
                    current.push_str(word);
                }
            } else if current.len() + 1 + word.len() <= max_chars {
                current.push(' ');
                current.push_str(word);
            } else {
                result.push(std::mem::take(&mut current));
                if word.len() > max_chars {
                    for chunk in word.as_bytes().chunks(max_chars) {
                        result.push(String::from_utf8_lossy(chunk).into_owned());
                    }
                } else {
                    current.push_str(word);
                }
            }
        }
        if !current.is_empty() {
            result.push(current);
        }
    }
    if result.is_empty() {
        result.push(String::new());
    }
    result
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "Critical" => 0,
        "High" => 1,
        "Medium" => 2,
        "Low" => 3,
        _ => 4,
    }
}

fn severity_color(sev: &str) -> (f32, f32, f32) {
    match sev {
        "Critical" => (0.78, 0.14, 0.18),
        "High" => (0.82, 0.34, 0.08),
        "Medium" => (0.72, 0.50, 0.05),
        "Low" => (0.14, 0.45, 0.72),
        _ => (0.35, 0.40, 0.48),
    }
}

pub fn default_report_filename(host: &str) -> String {
    let clean_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let host_part = if clean_host.is_empty() {
        "nas".to_string()
    } else {
        clean_host
    };
    format!("nas-security-report-{host_part}.pdf")
}

pub fn generate_encrypted_pdf_to_path(
    req: &PdfReportRequest,
    output_path: &Path,
) -> Result<(), String> {
    if req.password.trim().is_empty() {
        return Err("A non-empty password is required to encrypt the PDF report.".to_string());
    }

    let mut pdf = PdfBuilder::new();

    // Header banner
    pdf.draw_rect_filled(MARGIN_X, pdf.y + 8.0, CONTENT_WIDTH, 48.0, (0.09, 0.13, 0.22));
    pdf.draw_text_line(
        MARGIN_X + 14.0,
        pdf.y - 12.0,
        FontKind::Bold,
        16.0,
        (1.0, 1.0, 1.0),
        "NAS Security Guard - Security Audit Report",
    );
    let subtitle = format!(
        "Target: {} ({})   |   Generated: {}",
        if req.nas_host.is_empty() { "NAS" } else { &req.nas_host },
        req.nas_brand,
        req.generated_at
    );
    pdf.draw_text_line(
        MARGIN_X + 14.0,
        pdf.y - 30.0,
        FontKind::Regular,
        9.5,
        (0.78, 0.84, 0.94),
        &subtitle,
    );
    pdf.y -= 56.0;

    // Posture summary
    pdf.add_wrapped_text(
        "Executive Risk Summary",
        FontKind::Bold,
        12.5,
        16.0,
        0.0,
        (0.10, 0.14, 0.22),
    );
    pdf.draw_hr(0.8, (0.78, 0.82, 0.88));

    let mut counts = [0usize; 5];
    for f in &req.findings {
        counts[severity_rank(&f.severity) as usize] += 1;
    }

    let summary_line = format!(
        "Risk Score: {}/100 ({} Risk)   |   Total Findings: {}   |   Resolved: {}",
        req.risk_score,
        req.risk_level,
        req.findings.len(),
        req.resolved_count
    );
    pdf.add_wrapped_text(&summary_line, FontKind::Bold, 10.0, 14.0, 0.0, (0.15, 0.18, 0.24));

    let breakdown_line = format!(
        "Severity Breakdown:  Critical: {}  |  High: {}  |  Medium: {}  |  Low: {}  |  Info: {}",
        counts[0], counts[1], counts[2], counts[3], counts[4]
    );
    pdf.add_wrapped_text(&breakdown_line, FontKind::Regular, 9.5, 14.0, 0.0, (0.25, 0.30, 0.38));

    if let Some(conn) = &req.connection_info {
        let sys_line = format!(
            "System: {}  |  OS/DSM: {}  |  Sudo: {}  |  Uptime: {}",
            conn.hostname,
            conn.dsm_version,
            if conn.can_sudo { "Available" } else { "No" },
            conn.uptime
        );
        pdf.add_wrapped_text(&sys_line, FontKind::Regular, 9.0, 13.0, 0.0, (0.30, 0.35, 0.42));
    }

    if let Some(chains) = &req.attack_chains {
        if !chains.is_empty() {
            pdf.add_gap(8.0);
            pdf.add_wrapped_text(
                "Cross-Finding Attack Chains",
                FontKind::Bold,
                12.5,
                16.0,
                0.0,
                (0.70, 0.16, 0.16),
            );
            pdf.draw_hr(0.8, (0.88, 0.72, 0.72));
            for (c_idx, chain) in chains.iter().enumerate() {
                pdf.ensure_space(45.0);
                pdf.add_wrapped_text(
                    &format!("{}. [{}] {}", c_idx + 1, chain.severity.to_uppercase(), chain.title),
                    FontKind::Bold,
                    10.0,
                    13.5,
                    0.0,
                    severity_color(&chain.severity),
                );
                if !chain.steps.is_empty() {
                    pdf.add_wrapped_text(
                        &format!("Chain: {}", chain.steps.join(" -> ")),
                        FontKind::Regular,
                        9.0,
                        12.5,
                        10.0,
                        (0.20, 0.24, 0.30),
                    );
                }
                if !chain.impact.trim().is_empty() {
                    pdf.add_wrapped_text(
                        &format!("Impact: {}", chain.impact.trim()),
                        FontKind::Regular,
                        9.0,
                        12.5,
                        10.0,
                        (0.24, 0.28, 0.36),
                    );
                }
                pdf.add_gap(4.0);
            }
        }
    }

    pdf.add_gap(10.0);
    pdf.add_wrapped_text(
        "Detailed Findings & Recommendations",
        FontKind::Bold,
        12.5,
        16.0,
        0.0,
        (0.10, 0.14, 0.22),
    );
    pdf.draw_hr(0.8, (0.78, 0.82, 0.88));

    let mut sorted_findings: Vec<&PdfFinding> = req.findings.iter().collect();
    sorted_findings.sort_by_key(|f| severity_rank(&f.severity));

    if sorted_findings.is_empty() {
        pdf.add_wrapped_text(
            "No security findings were recorded in this audit.",
            FontKind::Regular,
            10.0,
            14.0,
            0.0,
            (0.25, 0.30, 0.38),
        );
    }

    for (idx, f) in sorted_findings.iter().enumerate() {
        pdf.ensure_space(60.0);
        let status_tag = if f.resolved { " [RESOLVED]" } else { "" };
        let heading = format!(
            "{}. [{}]{} {} ({})",
            idx + 1,
            f.severity.to_uppercase(),
            status_tag,
            f.title,
            f.category
        );
        let sev_rgb = if f.resolved {
            (0.12, 0.52, 0.28)
        } else {
            severity_color(&f.severity)
        };
        pdf.add_wrapped_text(&heading, FontKind::Bold, 10.5, 14.0, 0.0, sev_rgb);

        if !f.evidence.trim().is_empty() {
            pdf.add_wrapped_text(
                &format!("Evidence: {}", f.evidence.trim()),
                FontKind::Regular,
                9.2,
                13.0,
                10.0,
                (0.20, 0.24, 0.30),
            );
        }

        if let Some(refs) = &f.compliance_refs {
            if !refs.is_empty() {
                pdf.add_wrapped_text(
                    &format!("Compliance: {}", refs.join(" | ")),
                    FontKind::Regular,
                    8.8,
                    12.0,
                    10.0,
                    (0.28, 0.34, 0.48),
                );
            }
        }

        if let Some(simple) = &f.simple_example {
            if !simple.trim().is_empty() {
                pdf.add_wrapped_text(
                    &format!("Plain-English Impact: {}", simple.trim()),
                    FontKind::Regular,
                    9.2,
                    13.0,
                    10.0,
                    (0.24, 0.28, 0.36),
                );
            }
        }

        if !f.recommendation.trim().is_empty() {
            pdf.add_wrapped_text(
                &format!("Recommendation: {}", f.recommendation.trim()),
                FontKind::Regular,
                9.2,
                13.0,
                10.0,
                (0.12, 0.16, 0.22),
            );
        }

        if let Some(cmd) = &f.fix_command {
            if !cmd.trim().is_empty() {
                pdf.add_wrapped_text(
                    &format!("Fix Command: {}", cmd.trim()),
                    FontKind::Mono,
                    8.5,
                    12.0,
                    14.0,
                    (0.15, 0.28, 0.42),
                );
            }
        }

        if let Some(manual) = &f.manual_ui_step {
            if !manual.trim().is_empty() {
                pdf.add_wrapped_text(
                    &format!("Manual UI Steps: {}", manual.trim()),
                    FontKind::Regular,
                    9.0,
                    12.5,
                    10.0,
                    (0.25, 0.28, 0.35),
                );
            }
        }

        if let Some(fix_summary) = &f.fix_summary {
            if !fix_summary.trim().is_empty() {
                pdf.add_wrapped_text(
                    &format!("Fix Applied: {}", fix_summary.trim()),
                    FontKind::Regular,
                    9.0,
                    12.5,
                    10.0,
                    (0.12, 0.48, 0.26),
                );
            }
        }

        pdf.add_gap(6.0);
        pdf.draw_hr(0.4, (0.88, 0.90, 0.94));
    }

    let title = format!(
        "NAS Security Guard Report - {}",
        if req.nas_host.is_empty() { "NAS" } else { &req.nas_host }
    );
    let mut doc = pdf.build_document(&title)?;

    // Generate 32 random bytes for AES-256 file encryption key
    let mut file_key = [0u8; 32];
    file_key[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    file_key[16..].copy_from_slice(Uuid::new_v4().as_bytes());

    let crypt_filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> =
        BTreeMap::from([(b"StdCF".to_vec(), Arc::new(Aes256CryptFilter) as Arc<dyn CryptFilter>)]);

    let enc_state = EncryptionState::try_from(EncryptionVersion::V5 {
        encrypt_metadata: true,
        crypt_filters,
        file_encryption_key: &file_key,
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: &req.password,
        user_password: &req.password,
        permissions: Permissions::all(),
    })
    .map_err(|e| format!("Failed to initialize PDF encryption: {e}"))?;

    doc.encrypt(&enc_state)
        .map_err(|e| format!("Failed to encrypt PDF: {e}"))?;

    doc.save(output_path)
        .map_err(|e| format!("Failed to write PDF file: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(password: &str) -> PdfReportRequest {
        PdfReportRequest {
            password: password.to_string(),
            nas_host: "192.168.1.10".to_string(),
            nas_brand: "Synology DSM".to_string(),
            generated_at: "2026-12-06 18:00:00".to_string(),
            risk_score: 65,
            risk_level: "High".to_string(),
            resolved_count: 1,
            connection_info: Some(PdfConnectionInfo {
                hostname: "nas-main".to_string(),
                dsm_version: "DSM 7.2.1".to_string(),
                uptime: "14 days".to_string(),
                can_sudo: true,
            }),
            findings: vec![
                PdfFinding {
                    severity: "Critical".to_string(),
                    category: "ssh".to_string(),
                    title: "Root login enabled over SSH".to_string(),
                    evidence: "PermitRootLogin yes in /etc/ssh/sshd_config".to_string(),
                    simple_example: Some("Attackers can try to guess the root password directly.".to_string()),
                    recommendation: "Set PermitRootLogin no and reload sshd.".to_string(),
                    fix_command: Some("sudo sed -i 's/PermitRootLogin yes/PermitRootLogin no/' /etc/ssh/sshd_config".to_string()),
                    manual_ui_step: None,
                    resolved: false,
                    fix_summary: None,
                    compliance_refs: Some(vec!["CIS Linux 5.2.10".to_string()]),
                },
                PdfFinding {
                    severity: "Info".to_string(),
                    category: "firewall".to_string(),
                    title: "Firewall enabled".to_string(),
                    evidence: "Active rules verified".to_string(),
                    simple_example: None,
                    recommendation: "No action required.".to_string(),
                    fix_command: None,
                    manual_ui_step: None,
                    resolved: true,
                    fix_summary: Some("Verified active".to_string()),
                    compliance_refs: None,
                },
            ],
            attack_chains: Some(vec![PdfAttackChain {
                title: "SSH Root Brute Force".to_string(),
                severity: "Critical".to_string(),
                steps: vec!["Port 22 exposed".to_string(), "PermitRootLogin yes".to_string()],
                impact: "Direct root compromise".to_string(),
            }]),
        }
    }

    #[test]
    fn rejects_empty_password() {
        let req = sample_request("   ");
        let path = std::env::temp_dir().join("test_empty_pw.pdf");
        let res = generate_encrypted_pdf_to_path(&req, &path);
        assert!(res.is_err());
    }

    #[test]
    fn generates_aes256_encrypted_pdf_and_decrypts_with_password() {
        let req = sample_request("S3cur3-PDF-Pass!");
        let path = std::env::temp_dir().join(format!("nas_sec_test_{}.pdf", Uuid::new_v4()));
        generate_encrypted_pdf_to_path(&req, &path).expect("PDF generation should succeed");

        let bytes = std::fs::read(&path).expect("Should read generated PDF");
        assert!(bytes.starts_with(b"%PDF-"));

        // Verify lopdf sees it as encrypted and can decrypt with the user password
        let loaded = Document::load(&path).expect("Should load encrypted PDF structure");
        assert!(loaded.is_encrypted(), "PDF must be encrypted");

        let decrypted = Document::load_with_password(&path, "S3cur3-PDF-Pass!");
        assert!(decrypted.is_ok(), "Should decrypt with the provided password");

        let wrong_pw = Document::load_with_password(&path, "wrong-password");
        assert!(wrong_pw.is_err(), "Wrong password must fail decryption");

        let _ = std::fs::remove_file(&path);
    }
}
