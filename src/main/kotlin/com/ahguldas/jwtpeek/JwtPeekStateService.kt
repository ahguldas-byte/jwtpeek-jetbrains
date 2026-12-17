package com.ahguldas.jwtpeek

import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.PersistentStateComponent
import com.intellij.openapi.components.State
import com.intellij.openapi.components.Storage
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

@State(name = "JwtPeekState", storages = [Storage("jwtpeek-pro.xml")])
class JwtPeekStateService : PersistentStateComponent<JwtPeekStateService.StateData> {
    data class StateData(var proActive: Boolean = false, var licenseKey: String = "")
    private var state = StateData()

    override fun getState(): StateData = state
    override fun loadState(s: StateData) { state = s }

    fun isPro(): Boolean = state.proActive && state.licenseKey.isNotBlank()

    fun validatePolarKey(rawKey: String): Boolean {
        val key = rawKey.trim()
        if (key.length < 8) return false
        return try {
            val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build()
            val body = """{"key":"${key.replace("\"", "")}","organization_id":"$POLAR_ORG_ID"}"""
            val req = HttpRequest.newBuilder()
                .uri(URI.create("https://api.polar.sh/v1/customer-portal/license-keys/validate"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .timeout(Duration.ofSeconds(12))
                .build()
            val resp = client.send(req, HttpResponse.BodyHandlers.ofString())
            if (resp.statusCode() in 200..299 && resp.body().contains("\"id\"")) {
                state.proActive = true
                state.licenseKey = key
                true
            } else false
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        const val POLAR_ORG_ID = "851767e0-8e67-4d0e-aa95-508a41d0eb48"
        const val CHECKOUT_URL = "https://buy.polar.sh/polar_cl_DKkeTlhE9NK6Vs89WHUHsKYrKZ4d4ls4ZuKxa4X3H8F"
        fun getInstance(): JwtPeekStateService =
            ApplicationManager.getApplication().getService(JwtPeekStateService::class.java)
    }
}
