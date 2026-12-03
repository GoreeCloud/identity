package com.goreecloud.identity

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.goreecloud.ui.material3.GoreeCloudExpressiveTheme

private val destinations = mapOf(
 "Overview" to listOf("Accounts","Sessions","Passkeys"),
 "Applications" to listOf("OpenID Connect","SAML","LDAP"),
 "Security" to listOf("Access policies","Recovery","MIPS integration")
)

class MainActivity : ComponentActivity() {
 override fun onCreate(savedInstanceState: Bundle?) {
  super.onCreate(savedInstanceState)
  setContent { GoreeCloudExpressiveTheme {
   var section by rememberSaveable { mutableStateOf("Overview") }
   Surface(modifier = Modifier.fillMaxSize()) {
    Scaffold(bottomBar = {
     NavigationBar {
      destinations.keys.forEach { destination ->
       NavigationBarItem(selected=section==destination,onClick={section=destination},
        icon={Text(when(destination){"Overview"->"◎";"Applications"->"▦";else->"◇"})},
        label={Text(destination)})
      }
     }
    }) { padding ->
     Column(Modifier.padding(padding).fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),verticalArrangement=Arrangement.spacedBy(14.dp)) {
      Text("GoreeCloud Identity",style=MaterialTheme.typography.headlineMedium)
      ElevatedCard(Modifier.fillMaxWidth()) {
       Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
        Text("Development preview",style=MaterialTheme.typography.titleMedium)
        Text("No account connected. Authentication is not available.")
       }
      }
      Text(section,style=MaterialTheme.typography.titleLarge)
      destinations.getValue(section).forEach { name ->
       OutlinedCard(Modifier.fillMaxWidth()){
        Column(Modifier.padding(16.dp),verticalArrangement=Arrangement.spacedBy(4.dp)){
         Text(name,style=MaterialTheme.typography.titleMedium)
         Text("Planned",style=MaterialTheme.typography.bodyMedium)
        }
       }
      }
      Text("Offline preview · No credentials or personal data collected.",style=MaterialTheme.typography.bodySmall)
     }
    }
   }
  } }
 }
}
