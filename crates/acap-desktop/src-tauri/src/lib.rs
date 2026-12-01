//! Tauri v2 native IPC shell for ACAP Desktop.
//!
//! Delegates 100% of cryptographic, vault, template, compliance, and LAN sync logic to
//! `acap-desktop-core::DesktopService`, exposing every backend operation cleanly as a
//! `#[tauri::command(rename_all = "snake_case")]` matching `crates/acap-desktop/ui/src/api/acapBridge.ts` 1:1.

use std::path::PathBuf;

use acap_desktop_core::{
    decode_base64_input, AdminSessionDto, AdminStatusDto, ApplyTrustBundleResult, CborBudgetDto,
    CompanyLogo, CompanyProfile, DesktopIpcError, DesktopService, DesktopVerifyResponse,
    DetectPageQrsResponse, DocumentTemplate, EstimateCborBudgetInput, ExportPrintInput,
    ExportPrintResult, MandateSummaryDto, PreviewQrStampInput, PreviewQrStampResponse,
    SaveTemplateResult, SignDocumentInput, SignDocumentResult, SyncReport, VaultKeyEntry,
    VerifyArtifactInput, WorkspaceStatusDto,
};
use tauri::{Manager, State};

type IpcResult<T> = Result<T, DesktopIpcError>;

#[tauri::command(rename_all = "snake_case")]
fn get_workspace_status(service: State<'_, DesktopService>) -> IpcResult<WorkspaceStatusDto> {
    service.get_workspace_status().map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn set_local_org_id(
    service: State<'_, DesktopService>,
    org_id: String,
) -> IpcResult<WorkspaceStatusDto> {
    service.set_local_org_id(&org_id).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn configure_distributor_pubkey(
    service: State<'_, DesktopService>,
    pubkey_hex: String,
) -> IpcResult<WorkspaceStatusDto> {
    service
        .configure_distributor_pubkey(&pubkey_hex)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn apply_trust_bundle(
    service: State<'_, DesktopService>,
    bundle_base64: String,
) -> IpcResult<ApplyTrustBundleResult> {
    let bytes = decode_base64_input(&bundle_base64, "bundle_base64")?;
    service.apply_trust_bundle(&bytes).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn import_mandate(
    service: State<'_, DesktopService>,
    mandate_base64: String,
) -> IpcResult<MandateSummaryDto> {
    let bytes = decode_base64_input(&mandate_base64, "mandate_base64")?;
    service.import_mandate(&bytes).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn set_lan_sync_dir(
    service: State<'_, DesktopService>,
    path: Option<String>,
) -> IpcResult<WorkspaceStatusDto> {
    service
        .set_lan_sync_dir(path.as_deref())
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn sync_lan_workspace(service: State<'_, DesktopService>) -> IpcResult<SyncReport> {
    service.sync_lan_workspace().map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn vault_list_keys(service: State<'_, DesktopService>) -> IpcResult<Vec<VaultKeyEntry>> {
    service.vault_list_keys().map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn vault_generate_key(
    service: State<'_, DesktopService>,
    kid: String,
    label: String,
    passphrase: String,
) -> IpcResult<VaultKeyEntry> {
    service
        .vault_generate_key(&kid, &label, &passphrase)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn vault_import_key(
    service: State<'_, DesktopService>,
    kid: String,
    label: String,
    passphrase: String,
    secret_key_hex: String,
) -> IpcResult<VaultKeyEntry> {
    service
        .vault_import_key_hex(&kid, &label, &passphrase, &secret_key_hex)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn vault_delete_key(service: State<'_, DesktopService>, kid: String) -> IpcResult<()> {
    service.vault_delete_key(&kid).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn admin_configure_passphrase(
    service: State<'_, DesktopService>,
    passphrase: String,
) -> IpcResult<AdminStatusDto> {
    service
        .admin_configure_passphrase(&passphrase)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn admin_unlock(
    service: State<'_, DesktopService>,
    passphrase: String,
) -> IpcResult<AdminSessionDto> {
    service.admin_unlock(&passphrase).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn admin_lock(service: State<'_, DesktopService>) -> IpcResult<()> {
    service.admin_lock();
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
fn estimate_cbor_budget(
    service: State<'_, DesktopService>,
    input: EstimateCborBudgetInput,
) -> IpcResult<CborBudgetDto> {
    service.estimate_cbor_budget(&input).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn estimate_template_worst_case_cbor(
    service: State<'_, DesktopService>,
    template: DocumentTemplate,
    reserve_device_uuid: bool,
) -> IpcResult<CborBudgetDto> {
    service
        .estimate_template_worst_case_cbor(&template, reserve_device_uuid)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn detect_page_qrs(
    service: State<'_, DesktopService>,
    pdf_base64: String,
    page_num: u32,
) -> IpcResult<DetectPageQrsResponse> {
    let pdf_bytes = decode_base64_input(&pdf_base64, "pdf_base64")?;
    service
        .detect_page_qrs(&pdf_bytes, page_num)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn preview_qr_stamp(
    service: State<'_, DesktopService>,
    input: PreviewQrStampInput,
) -> IpcResult<PreviewQrStampResponse> {
    let sample_pdf = match input.sample_pdf_base64.as_deref() {
        Some(b64) if !b64.trim().is_empty() => {
            Some(decode_base64_input(b64, "sample_pdf_base64")?)
        }
        _ => None,
    };
    service
        .preview_qr_stamp(
            sample_pdf.as_deref(),
            &input.placement,
            &input.style,
            input.include_logo,
            input.template_id.as_deref(),
        )
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn sign_document(
    service: State<'_, DesktopService>,
    input: SignDocumentInput,
) -> IpcResult<SignDocumentResult> {
    service.sign_document(&input).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn export_print_from_signed(
    service: State<'_, DesktopService>,
    input: ExportPrintInput,
) -> IpcResult<ExportPrintResult> {
    service.export_print_from_signed(&input).map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn verify_artifact(
    service: State<'_, DesktopService>,
    input: VerifyArtifactInput,
) -> IpcResult<DesktopVerifyResponse> {
    let bytes = decode_base64_input(&input.input_base64, "input_base64")?;
    service
        .verify_artifact(&bytes, input.expected_context)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn list_templates(service: State<'_, DesktopService>) -> IpcResult<Vec<DocumentTemplate>> {
    service.list_templates().map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn export_template_json(
    service: State<'_, DesktopService>,
    template_id: String,
) -> IpcResult<String> {
    service
        .export_template_json(&template_id)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn get_company_profile(service: State<'_, DesktopService>) -> IpcResult<Option<CompanyProfile>> {
    service.get_company_profile().map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn save_template(
    service: State<'_, DesktopService>,
    admin_token: String,
    template: DocumentTemplate,
) -> IpcResult<SaveTemplateResult> {
    service
        .save_template(&admin_token, template)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn delete_template(
    service: State<'_, DesktopService>,
    admin_token: String,
    template_id: String,
) -> IpcResult<()> {
    service
        .delete_template(&admin_token, &template_id)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn import_template_json(
    service: State<'_, DesktopService>,
    admin_token: String,
    template_json: String,
) -> IpcResult<SaveTemplateResult> {
    service
        .import_template_json(&admin_token, &template_json)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn save_company_profile(
    service: State<'_, DesktopService>,
    admin_token: String,
    profile: CompanyProfile,
) -> IpcResult<CompanyProfile> {
    service
        .save_company_profile(&admin_token, profile)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn upload_company_logo(
    service: State<'_, DesktopService>,
    admin_token: String,
    image_base64: String,
    logo_area_ratio: f64,
) -> IpcResult<CompanyLogo> {
    let raw_bytes = decode_base64_input(&image_base64, "image_base64")?;
    service
        .upload_company_logo(&admin_token, &raw_bytes, logo_area_ratio)
        .map_err(Into::into)
}

#[tauri::command(rename_all = "snake_case")]
fn generate_sample_agt_invoice(service: State<'_, DesktopService>) -> IpcResult<String> {
    service.generate_sample_agt_invoice().map_err(Into::into)
}

/// Launches the ACAP Desktop Tauri v2 application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_dir = match std::env::var_os("ACAP_DESKTOP_APP_DIR") {
                Some(override_dir) if !override_dir.is_empty() => PathBuf::from(override_dir),
                _ => app
                    .path()
                    .app_data_dir()
                    .map_err(|e| format!("failed to resolve ACAP Desktop app_data_dir: {e}"))?,
            };
            let service = DesktopService::open(&app_dir)
                .map_err(|e| format!("failed to initialize ACAP DesktopService: {e}"))?;
            app.manage(service);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_workspace_status,
            set_local_org_id,
            configure_distributor_pubkey,
            apply_trust_bundle,
            import_mandate,
            set_lan_sync_dir,
            sync_lan_workspace,
            vault_list_keys,
            vault_generate_key,
            vault_import_key,
            vault_delete_key,
            admin_configure_passphrase,
            admin_unlock,
            admin_lock,
            estimate_cbor_budget,
            estimate_template_worst_case_cbor,
            detect_page_qrs,
            preview_qr_stamp,
            sign_document,
            export_print_from_signed,
            verify_artifact,
            list_templates,
            export_template_json,
            get_company_profile,
            save_template,
            delete_template,
            import_template_json,
            save_company_profile,
            upload_company_logo,
            generate_sample_agt_invoice,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ACAP Desktop Tauri application");
}
