package com.goreecloud.identity

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme

class MainActivity : ComponentActivity() {
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  setContent { GoreeCloudExpressiveTheme {
   var expanded by remember { mutableStateOf(false) }
   Surface(modifier = Modifier.fillMaxSize()) {
    Column(Modifier.safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),verticalArrangement=Arrangement.spacedBy(16.dp)) {
     Text("GoreeCloud Identity",style=MaterialTheme.typography.headlineMedium)
     Text("Development preview",style=MaterialTheme.typography.titleMedium)
     Text("No account is connected. Sign-in and approvals are not available yet.")
     FilledTonalButton(onClick={expanded=!expanded}) { Text(if(expanded) "Hide capability details" else "View capability details") }
     if(expanded) listOf("Accounts","Applications","Passkeys","Sessions","Approvals").forEach { name ->
      Row(Modifier.fillMaxWidth(),horizontalArrangement=Arrangement.SpaceBetween) { Text(name);Text("Planned") }
     }
     Text("No network access, credentials, or personal data in this preview.",style=MaterialTheme.typography.bodySmall)
    }
   }
  } }
 }
}
