# ACAP

Terms used in the desktop UI and in user-facing documents. Definitions only, no implementation detail.

## Language

**ACAP**:
The standalone name of the platform and protocol, originally derived from *Atestação Criptográfica de Autoridade e Proveniência*. Used by itself without an acronym expansion underneath.
_Avoid_: expanding the acronym in UI titles, subtitles, or product names; AuthorityEnvelope (in user-facing text)

**Assinatura digital**:
The Ed25519 cryptographic signature sealed in the JUMBF envelope.
_Avoid_: assinatura manuscrita, desenho à mão

**Verificação**:
The act of checking a document.
_Avoid_: veredito, validade

**Veredito**:
The overall result of a verification, for example "válido com ressalva".
_Avoid_: verificação, validade

**Validade**:
The property of a single signature inside a document.
_Avoid_: verificação, veredito

**Signatário**:
The person or role that signs a document.
_Avoid_: Autor

**Modelo**:
A saved document model, stored as a `.acap-tpl` file.
_Avoid_: Template (in visible text; `.acap-tpl` stays as the extension)

**Cofre**:
The local store for private keys and mandates, protected with Argon2id.
_Avoid_: Digital ID

**Identidade Legal**:
The legal identity of an organisation, delivered in a `.acap-tb` file.
_Avoid_: perfil operacional

**Mandato**:
The authorisation that links a signatário to a key and a scope of signing.
_Avoid_: certificado

**TrustBundle**:
The signed bundle of trust data loaded locally, in a `.acap-tb` file.

**TrustFloor**:
The persistent minimum sequence below which no TrustBundle is accepted.

**Campos críticos**:
Fields sealed in the envelope and projected into the QR code.
