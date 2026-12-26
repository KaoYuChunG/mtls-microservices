package com.example.ordermtls

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import com.example.ordermtls.presentation.AuthUiState
import com.example.ordermtls.presentation.AuthViewModel
import com.example.ordermtls.presentation.AuthViewModelFactory
import com.example.ordermtls.ui.theme.OrderMtlsTheme

class MainActivity : ComponentActivity() {
    private val viewModel: AuthViewModel by viewModels {
        AuthViewModelFactory(applicationContext)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            OrderMtlsTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    AuthScreen(
                        viewModel = viewModel,
                        modifier = Modifier
                            .padding(innerPadding)
                            .fillMaxSize(),
                    )
                }
            }
        }
    }
}

@Composable
private fun AuthScreen(viewModel: AuthViewModel, modifier: Modifier = Modifier) {
    val state by viewModel.state.collectAsState()
    val context = LocalContext.current
    var baseUrl by remember { mutableStateOf(BuildConfig.BASE_URL) }
    var username by remember { mutableStateOf("") }
    var loginPassword by remember { mutableStateOf("") }
    var p12Password by remember { mutableStateOf("") }
    var useInvalidCa by remember { mutableStateOf(false) }
    var omitClientCertificate by remember { mutableStateOf(false) }
    var localNetworkPermissionError by remember { mutableStateOf<String?>(null) }

    val localNetworkPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        localNetworkPermissionError = if (granted) {
            null
        } else {
            "Local network permission is required to reach 10.0.2.2 on Android 17+"
        }
    }

    LaunchedEffect(Unit) {
        if (BuildConfig.ENABLE_DEBUG_MTLS_TEST_UI &&
            Build.VERSION.SDK_INT >= 37 &&
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.ACCESS_LOCAL_NETWORK,
            ) != PackageManager.PERMISSION_GRANTED
        ) {
            localNetworkPermissionLauncher.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }
    }

    Column(
        modifier = modifier
            .padding(20.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text("mTLS Login", style = MaterialTheme.typography.headlineMedium)

        if (BuildConfig.ENABLE_DEBUG_MTLS_TEST_UI) {
            OutlinedTextField(
                value = baseUrl,
                onValueChange = { baseUrl = it },
                label = { Text("Backend HTTPS URL") },
                modifier = Modifier.fillMaxWidth(),
            )
        } else {
            Text("Backend: ${BuildConfig.BASE_URL}")
        }
        OutlinedTextField(
            value = username,
            onValueChange = { username = it },
            label = { Text("Username") },
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = loginPassword,
            onValueChange = { loginPassword = it },
            label = { Text("Login password") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth(),
        )
        if (BuildConfig.ENABLE_DEBUG_MTLS_TEST_UI) {
            OutlinedTextField(
                value = p12Password,
                onValueChange = { p12Password = it },
                label = { Text("Test .p12 password") },
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = useInvalidCa, onCheckedChange = {
                    useInvalidCa = it
                    if (it) omitClientCertificate = false
                })
                Text("Use untrusted CA (negative test)")
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = omitClientCertificate, onCheckedChange = {
                    omitClientCertificate = it
                    if (it) useInvalidCa = false
                })
                Text("Omit client certificate (negative test)")
            }
        }

        Button(
            onClick = {
                val isDebugTestUiEnabled = BuildConfig.ENABLE_DEBUG_MTLS_TEST_UI
                val clientP12Password = if (isDebugTestUiEnabled) {
                    p12Password.toCharArray()
                } else {
                    charArrayOf()
                }
                if (isDebugTestUiEnabled) p12Password = ""
                if (isDebugTestUiEnabled &&
                    Build.VERSION.SDK_INT >= 37 &&
                    ContextCompat.checkSelfPermission(
                        context,
                        Manifest.permission.ACCESS_LOCAL_NETWORK,
                    ) != PackageManager.PERMISSION_GRANTED
                ) {
                    clientP12Password.fill('\u0000')
                    localNetworkPermissionLauncher.launch(Manifest.permission.ACCESS_LOCAL_NETWORK)
                    return@Button
                }
                localNetworkPermissionError = null
                viewModel.login(
                    baseUrl = baseUrl,
                    username = username,
                    password = loginPassword,
                    caAsset = when {
                        !isDebugTestUiEnabled -> null
                        useInvalidCa -> "invalid-ca.crt"
                        else -> "private-ca.crt"
                    },
                    clientP12Asset = if (isDebugTestUiEnabled && !omitClientCertificate) {
                        "android-client.p12"
                    } else {
                        null
                    },
                    clientP12Password = clientP12Password,
                    activeSpkiPin = BuildConfig.SPKI_PIN_ACTIVE,
                    backupSpkiPin = BuildConfig.SPKI_PIN_BACKUP,
                    pinningRequired = BuildConfig.PINNING_REQUIRED,
                )
            },
            enabled = state !is AuthUiState.Loading,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Login over mTLS")
        }

        localNetworkPermissionError?.let { message ->
            Text(
                message,
                color = MaterialTheme.colorScheme.error,
            )
        }

        Button(
            onClick = viewModel::protectedRequest,
            enabled = state.hasActiveSession,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Call protected API")
        }

        Button(
            onClick = viewModel::logout,
            enabled = state.hasActiveSession,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Logout")
        }

        when (val current = state) {
            AuthUiState.Idle -> Text("Ready")
            AuthUiState.Loading -> CircularProgressIndicator()
            AuthUiState.Unauthenticated -> Text("Unauthenticated")
            is AuthUiState.Authenticated -> Text(
                "Authenticated: ${current.identity.subject}; roles=${current.identity.roles.joinToString()}",
            )
            is AuthUiState.Protected -> Text(
                "Authenticated: ${current.identity.subject}; roles=${current.identity.roles.joinToString()}\n" +
                    "Protected response: ${current.response}",
            )
            is AuthUiState.ProtectedError -> Text(
                current.message,
                color = MaterialTheme.colorScheme.error,
            )
            is AuthUiState.Error -> Text(
                current.message,
                color = MaterialTheme.colorScheme.error,
            )
        }
    }
}
