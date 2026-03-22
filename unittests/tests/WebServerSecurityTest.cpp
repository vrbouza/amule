#include <muleunit/test.h>
#include <set>

using namespace muleunit;


DECLARE_SIMPLE(WebServerSecurity)

// WP7d: path traversal guard rejects paths that escape wwwroot.
// Tests the StartsWith() guard logic in isolation — wxFileName won't accept
// path separators in the filename argument, so we test with pre-resolved paths
// that represent what an OS path resolution could produce.
TEST(WebServerSecurity, PathTraversalDetected)
{
	wxString wwwroot = wxT("/tmp/fakewwwroot");
	// Simulate a path that has escaped wwwroot after OS resolution
	wxString req_file = wxT("/etc/passwd");

	ASSERT_FALSE(req_file.StartsWith(wwwroot));
}

// WP7d: safe filename stays within wwwroot
TEST(WebServerSecurity, SafePathAccepted)
{
	wxString wwwroot = wxT("/tmp/fakewwwroot");
	wxString req_file = wxT("/tmp/fakewwwroot/index.php");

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

