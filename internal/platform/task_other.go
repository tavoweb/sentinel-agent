//go:build !windows

package platform

// EnsureScheduledTaskHealth is a no-op on non-Windows platforms (Linux uses systemd).
func EnsureScheduledTaskHealth(serverURL, token, nodeName, groupName, env string, tags []string) {
}
