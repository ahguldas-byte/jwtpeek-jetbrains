package com.ahguldas.jwtpeek

import com.intellij.ide.BrowserUtil
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.ui.Messages
import java.awt.Toolkit
import java.awt.datatransfer.StringSelection
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

object JwtEngine {
    fun b64UrlDecode(s: String): String {
        val padded = s.replace('-', '+').replace('_', '/').let {
            val rem = it.length % 4
            if (rem == 0) it else it + "=".repeat(4 - rem)
        }
        return String(Base64.getDecoder().decode(padded), StandardCharsets.UTF_8)
    }

    fun b64UrlEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun extractToken(raw: String): String {
        val cleaned = raw.trim().removePrefix("Bearer ").removePrefix("bearer ").trim('"', '\'', '`', ' ')
        val m = Regex("""eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*""").find(cleaned)
        return m?.value ?: cleaned
    }

    fun decodeSummary(raw: String): String {
        val tok = extractToken(raw)
        val parts = tok.split(".")
        if (parts.size != 3) throw IllegalArgumentException("Expected 3 dot-separated JWT segments.")
        val header = b64UrlDecode(parts[0])
        val payload = b64UrlDecode(parts[1])
        val expMatch = Regex(""""exp"\s*:\s*(\d+)""").find(payload)
        val expLine = if (expMatch != null) {
            val expSec = expMatch.groupValues[1].toLong()
            val nowSec = Instant.now().epochSecond
            val diff = expSec - nowSec
            val iso = Instant.ofEpochSecond(expSec).toString()
            if (diff <= 0) "EXPIRED (${-diff}s ago — $iso)" else "VALID (${diff}s left — until $iso)"
        } else {
            "No exp claim"
        }
        return "Status: $expLine\n\n=== HEADER ===\n$header\n\n=== PAYLOAD ===\n$payload"
    }

    fun verifyHmac(raw: String, secret: String): Pair<Boolean, String> {
        val tok = extractToken(raw)
        val parts = tok.split(".")
        if (parts.size != 3) return false to "Invalid JWT format."
        val header = b64UrlDecode(parts[0])
        val alg = Regex(""""alg"\s*:\s*"([^"]+)"""").find(header)?.groupValues?.get(1)?.uppercase() ?: "UNKNOWN"
        val jca = when (alg) {
            "HS256" -> "HmacSHA256"
            "HS384" -> "HmacSHA384"
            "HS512" -> "HmacSHA512"
            else -> return false to "Algorithm $alg is not local HMAC (HS256/HS384/HS512)."
        }
        val mac = Mac.getInstance(jca)
        mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), jca))
        val expected = b64UrlEncode(mac.doFinal("${parts[0]}.${parts[1]}".toByteArray(StandardCharsets.UTF_8)))
        val ok = MessageDigest.isEqual(expected.toByteArray(), parts[2].toByteArray())
        return ok to if (ok) "Valid $alg signature!" else "Invalid $alg signature for provided secret."
    }

    fun signTestHs256(sub: String, secret: String, ttlSec: Long = 3600): String {
        val now = Instant.now().epochSecond
        val h = b64UrlEncode("""{"alg":"HS256","typ":"JWT"}""".toByteArray(StandardCharsets.UTF_8))
        val p = b64UrlEncode("""{"sub":"${sub.replace("\"", "")}","role":"admin","iat":$now,"exp":${now + ttlSec}}""".toByteArray(StandardCharsets.UTF_8))
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        val sig = b64UrlEncode(mac.doFinal("$h.$p".toByteArray(StandardCharsets.UTF_8)))
        return "$h.$p.$sig"
    }
}

private fun pickToken(e: AnActionEvent): String? {
    val editor = e.getData(CommonDataKeys.EDITOR)
    val selected = editor?.selectionModel?.selectedText?.trim()
    if (!selected.isNullOrBlank()) return selected
    return Messages.showInputDialog(e.project, "Paste a JWT or Bearer token (100% offline):", "JwtPeek", null)?.trim()
}

private fun requirePro(e: AnActionEvent, feature: String): Boolean {
    if (JwtPeekStateService.getInstance().isPro()) return true
    val choice = Messages.showYesNoDialog(
        e.project,
        "$feature is a JwtPeek Pro feature ($19/year via Polar.sh).\nOpen checkout page now?",
        "JwtPeek Pro",
        "Get Pro ($19/yr)",
        "Cancel",
        Messages.getInformationIcon()
    )
    if (choice == Messages.YES) BrowserUtil.browse(JwtPeekStateService.CHECKOUT_URL)
    return false
}

class DecodeJwtAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val raw = pickToken(e) ?: return
        try {
            Messages.showInfoMessage(e.project, JwtEngine.decodeSummary(raw), "JwtPeek — Offline Decode")
        } catch (ex: Exception) {
            Messages.showErrorDialog(e.project, ex.message ?: "Invalid JWT", "JwtPeek Error")
        }
    }
}

class VerifyJwtAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        if (!requirePro(e, "Local HMAC Signature Verification")) return
        val raw = pickToken(e) ?: return
        val secret = Messages.showPasswordDialog(e.project, "Enter HMAC signing secret (stays offline):", "JwtPeek Pro", null) ?: return
        val (ok, msg) = JwtEngine.verifyHmac(raw, secret)
        if (ok) Messages.showInfoMessage(e.project, msg, "JwtPeek Pro — Signature Valid")
        else Messages.showErrorDialog(e.project, msg, "JwtPeek Pro — Verification Failed")
    }
}

class GenerateJwtAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        if (!requirePro(e, "Signed Test JWT Generator")) return
        val sub = Messages.showInputDialog(e.project, "Subject (sub) claim:", "JwtPeek Pro — Generate JWT", null, "user_123", null) ?: return
        val secret = Messages.showInputDialog(e.project, "HS256 Signing Secret:", "JwtPeek Pro — Generate JWT", null, "dev-local-secret", null) ?: return
        val token = JwtEngine.signTestHs256(sub, secret)
        Toolkit.getDefaultToolkit().systemClipboard.setContents(StringSelection(token), null)
        Messages.showInfoMessage(e.project, "Signed HS256 test JWT copied to clipboard!\n\n$token", "JwtPeek Pro")
    }
}

class ActivateProAction : AnAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val key = Messages.showInputDialog(e.project, "Paste your JwtPeek Pro Polar.sh license key:", "Activate JwtPeek Pro", null) ?: return
        val ok = JwtPeekStateService.getInstance().validatePolarKey(key)
        if (ok) Messages.showInfoMessage(e.project, "JwtPeek Pro activated! All Pro features unlocked.", "JwtPeek Pro")
        else Messages.showErrorDialog(e.project, "Could not validate Polar license key.", "JwtPeek Pro")
    }
}
