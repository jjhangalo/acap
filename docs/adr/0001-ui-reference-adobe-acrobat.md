# UI reference: Adobe Acrobat desktop

The desktop UI follows the structure of Adobe Acrobat desktop's certificate signing flow and its Signatures panel: document first, an inspector for signing fields, one primary sign action with a confirmation step, and a list-detail view of validation results. Acrobat Sign envelopes, the All tools grid, DocuSign, and Smallpdf were considered and set aside because none of them covers offline certificate signing with a printed-QR verification path. We take structure and vocabulary from Acrobat, not its visual styling, ribbon, or cloud flows. The nav verb stays "Verificar Documento" because it also covers scan and camera input, which Acrobat's validate action does not.

## Consequences

Native `<dialog>` elements opened with `showModal()` are used for modal UI, starting with the admin unlock dialog as a tracer bullet for the Tauri WebView (Linux WebKitGTK). If WebKitGTK misbehaves there, we keep the custom modal and record why here.
