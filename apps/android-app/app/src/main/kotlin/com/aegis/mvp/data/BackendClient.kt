package com.aegis.mvp.data

import com.aegis.mvp.core.DeviceApi
import com.aegis.mvp.core.DeviceAssertionRequestDto
import com.aegis.mvp.core.DeviceAssertionResponseDto
import com.aegis.mvp.core.DeviceRevokeRequestDto
import com.aegis.mvp.core.DeviceRevokeResponseDto
import com.aegis.mvp.core.EnrollRequestDto
import com.aegis.mvp.core.EnrollResponseDto
import com.aegis.mvp.core.PendingChallengeDto
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.request.HttpRequestBuilder
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.serialization.json.Json

/**
 * Ktor client for the AEGIS **device** endpoints (`docs/wire-contract.md`).
 *
 * The app is a device client only. It holds no partner or admin credential. The partner
 * role (issuing enrollment codes and requesting challenges) lives in the local partner
 * harness. After enrollment every call carries the device token issued by the server.
 *
 * Nothing is logged by this client, so neither the device token nor request bodies reach
 * logcat.
 */
class BackendClient(private val baseUrl: String) : DeviceApi {

    /** A non-2xx response. Only the generic error code is kept. */
    class ApiException(val status: Int, val code: String?) : Exception("backend returned $status ${code ?: ""}".trim())

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
        // The backend rejects unknown fields, so optional nulls are omitted entirely.
        explicitNulls = false
    }

    private val client = HttpClient(CIO) {
        install(HttpTimeout) {
            requestTimeoutMillis = 10_000
            connectTimeoutMillis = 5_000
            socketTimeoutMillis = 10_000
        }
        expectSuccess = false
    }

    private fun url(path: String): String {
        check(baseUrl.isNotBlank()) { "backend URL is not configured in this build" }
        return baseUrl.trimEnd('/') + path
    }

    override suspend fun enroll(req: EnrollRequestDto): EnrollResponseDto =
        decode(client.post(url("/v1/devices/enroll")) { jsonBody(json.encodeToString(EnrollRequestDto.serializer(), req)) })

    override suspend fun pendingChallenges(deviceToken: String): List<PendingChallengeDto> =
        decode(client.get(url("/v1/device/challenges/pending")) { bearer(deviceToken) })

    override suspend fun submitAssertion(
        deviceToken: String,
        req: DeviceAssertionRequestDto,
    ): DeviceAssertionResponseDto = decode(
        client.post(url("/v1/device/assertions")) {
            bearer(deviceToken)
            jsonBody(json.encodeToString(DeviceAssertionRequestDto.serializer(), req))
        },
    )

    override suspend fun revoke(deviceToken: String, req: DeviceRevokeRequestDto): DeviceRevokeResponseDto =
        decode(
            client.post(url("/v1/device/revoke")) {
                bearer(deviceToken)
                jsonBody(json.encodeToString(DeviceRevokeRequestDto.serializer(), req))
            },
        )

    private fun HttpRequestBuilder.bearer(token: String) = header(HttpHeaders.Authorization, "Bearer $token")

    private fun HttpRequestBuilder.jsonBody(body: String) {
        contentType(ContentType.Application.Json)
        setBody(body)
    }

    private suspend inline fun <reified T> decode(resp: HttpResponse): T {
        val text = resp.bodyAsText()
        if (!resp.status.isSuccess()) {
            val code = runCatching {
                json.decodeFromString<ErrorEnvelope>(text).error.code
            }.getOrNull()
            throw ApiException(resp.status.value, code)
        }
        return json.decodeFromString(text)
    }

    fun close() = client.close()

    @kotlinx.serialization.Serializable
    private data class ErrorBody(val code: String)

    @kotlinx.serialization.Serializable
    private data class ErrorEnvelope(val error: ErrorBody)
}
