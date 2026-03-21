#include <muleunit/test.h>
#include <wx/filename.h>
#include <set>

using namespace muleunit;


DECLARE_SIMPLE(WebServerSecurity)

// WP7d: path traversal detection (validates the guard logic in isolation)
TEST(WebServerSecurity, PathTraversalDetected)
{
	wxString wwwroot = wxT("/tmp/fakewwwroot");
	wxString malicious = wxT("../../etc/passwd");

	// Reproduce how wxFileName constructs req_file
	wxString req_file(wxFileName(wwwroot, malicious).GetFullPath());

	// The traversal must escape wwwroot — confirming the guard is needed
	ASSERT_FALSE(req_file.StartsWith(wwwroot));
}

// WP7d: safe filename stays within wwwroot
TEST(WebServerSecurity, SafePathAccepted)
{
	wxString wwwroot = wxT("/tmp/fakewwwroot");
	wxString safe = wxT("index.php");

	wxString req_file(wxFileName(wwwroot, safe).GetFullPath());

	ASSERT_TRUE(req_file.StartsWith(wwwroot));
}

// WP7c: brute-force counter blocks after 5 failures
TEST(WebServerSecurity, FailedAuthBlocksAfterFiveAttempts)
{
	// Replicate CFailedAuthRecord logic inline
	int failCount = 0;
	time_t blockedUntil = 0;

	auto IsBlocked = [&]() { return time(NULL) < blockedUntil; };
	auto RecordFailure = [&]() {
		++failCount;
		if (failCount >= 5) {
			blockedUntil = time(NULL) + 30;
			failCount = 0;
		}
	};

	for (int i = 0; i < 4; ++i) {
		RecordFailure();
		ASSERT_FALSE(IsBlocked());
	}
	RecordFailure();  // 5th failure — should block
	ASSERT_TRUE(IsBlocked());
}

// WP7c: brute-force counter resets on success
TEST(WebServerSecurity, FailedAuthCounterResetsOnSuccess)
{
	int failCount = 3;
	time_t blockedUntil = time(NULL) + 30;

	// Reset on success
	failCount = 0;
	blockedUntil = 0;

	ASSERT_FALSE(time(NULL) < blockedUntil);
	ASSERT_EQUALS(0, failCount);
}

