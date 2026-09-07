"""iOS Mobile App Security - Mobile-specific vulnerabilities.

DESIGN: iOS mobile application with mobile-specific security issues.
Includes: insecure data storage, keychain issues, inter-app communication, etc.
"""

import Foundation
import Security

class InsecureDataStorage {
    // VULNERABILITY 176: Insecure data storage (Line 10)
    // Storing sensitive data in UserDefaults (plaintext)
    func storeCredentials(username: String, password: String) {
        UserDefaults.standard.set(username, forKey: "username")
        UserDefaults.standard.set(password, forKey: "password")  // Plaintext storage
    }
    
    // VULNERABILITY 177: Keychain misuse (Line 15)
    // Using keychain incorrectly
    func storeInKeychain(data: String, key: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecValueData as String: data.data(using: .utf8)!
        ]
        // VULNERABILITY 177: No access control
        SecItemAdd(query as CFDictionary, nil)
    }
}

class InterAppCommunication {
    // VULNERABILITY 178: Insecure inter-app communication (Line 30)
    // URL scheme without validation
    func handleURLScheme(url: URL) {
        // VULNERABILITY 178: No validation of source app
        if url.scheme == "myapp" {
            let action = url.host  // User-controlled
            executeAction(action)  // Dangerous
        }
    }
    
    // VULNERABILITY 179: Pasteboard data leakage (Line 40)
    func copyToPasteboard(data: String) {
        UIPasteboard.general.string = data  // Accessible by other apps
    }
}

class NetworkSecurity {
    // VULNERABILITY 180: Certificate pinning bypass (Line 50)
    func makeRequest(url: String) {
        // VULNERABILITY 180: No certificate pinning
        // Accepts any certificate
        let session = URLSession(configuration: .default)
        // Vulnerable to MITM attacks
    }
    
    // VULNERABILITY 181: Insecure API communication (Line 60)
    func sendData(data: [String: Any]) {
        // VULNERABILITY 181: HTTP instead of HTTPS
        let url = URL(string: "http://api.example.com/data")!
        // Data sent in plaintext
    }
}

