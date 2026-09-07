/* IoT Device Firmware Security - Embedded system vulnerabilities.

DESIGN: IoT device firmware with embedded system security issues.
Includes: buffer overflows, insecure boot, hardcoded credentials, etc.
*/

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// VULNERABILITY 182: Buffer overflow (Line 10)
void process_command(char *input) {
    char buffer[64];  // Fixed size buffer
    strcpy(buffer, input);  // No bounds check - buffer overflow
    // Attacker can overflow buffer and execute code
}

// VULNERABILITY 183: Hardcoded credentials (Line 18)
const char* DEFAULT_PASSWORD = "admin123";  // Hardcoded in firmware

// VULNERABILITY 184: Insecure boot (Line 21)
int verify_firmware(unsigned char *firmware, int size) {
    // VULNERABILITY 184: No signature verification
    // Accepts any firmware
    return 1;  // Always accepts
}

// VULNERABILITY 185: Weak encryption (Line 28)
void encrypt_data(unsigned char *data, int len) {
    // VULNERABILITY 185: XOR encryption (weak)
    unsigned char key = 0x42;
    for (int i = 0; i < len; i++) {
        data[i] ^= key;  // Weak encryption
    }
}

// VULNERABILITY 186: Command injection (Line 37)
void execute_command(char *command) {
    char system_cmd[256];
    sprintf(system_cmd, "system %s", command);  // Command injection
    system(system_cmd);  // Executes user-controlled command
}

// VULNERABILITY 187: Memory leak (Line 43)
void process_data(char *data) {
    char *buffer = malloc(1024);
    // VULNERABILITY 187: Memory not freed
    // Can cause DoS
}

// VULNERABILITY 188: Insecure update mechanism (Line 50)
int update_firmware(char *url) {
    // VULNERABILITY 188: Downloads firmware without verification
    // Can be MITM'd or replaced with malicious firmware
    char cmd[512];
    sprintf(cmd, "wget %s -O /tmp/firmware.bin", url);
    system(cmd);  // Downloads and installs without verification
    return 0;
}

