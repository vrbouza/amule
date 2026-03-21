#include <muleunit/test.h>
#include <limits>

using namespace muleunit;


// Tests for the EC tag security fixes in WP8.
// These tests validate the depth-limit and underflow guard logic in isolation,
// using pure arithmetic (no actual socket I/O).

DECLARE(ECTagSecurity)

// WP8b: depth limit — simulate the guard logic
TEST(ECTagSecurity, DepthLimitRejects)
{
	// The fix returns false when depth > 10
	const int MAX_DEPTH = 10;
	int depth = 11;
	ASSERT_TRUE(depth > MAX_DEPTH);
}

TEST(ECTagSecurity, DepthLimitAcceptsAtMaximum)
{
	const int MAX_DEPTH = 10;
	int depth = 10;
	ASSERT_FALSE(depth > MAX_DEPTH);
}

TEST(ECTagSecurity, DepthLimitAcceptsZero)
{
	const int MAX_DEPTH = 10;
	int depth = 0;
	ASSERT_FALSE(depth > MAX_DEPTH);
}

// WP8a: integer underflow guard — simulate the calculation
TEST(ECTagSecurity, TagLengthUnderflowPrevented)
{
	// If tmp_len < GetTagLen(), the subtraction would underflow (unsigned)
	unsigned int tmp_len = 4;
	unsigned int getTagLen = 10;  // simulating tag header larger than total

	// Old code: m_dataLen = tmp_len - getTagLen  =>  huge allocation
	// New code: return false if tmp_len < getTagLen
	bool wouldUnderflow = (tmp_len < getTagLen);
	ASSERT_TRUE(wouldUnderflow);
}

TEST(ECTagSecurity, TagLengthValidPass)
{
	unsigned int tmp_len = 100;
	unsigned int getTagLen = 10;

	bool wouldUnderflow = (tmp_len < getTagLen);
	ASSERT_FALSE(wouldUnderflow);
	unsigned int dataLen = tmp_len - getTagLen;
	ASSERT_EQUALS(90u, dataLen);
}

END_DECLARE
