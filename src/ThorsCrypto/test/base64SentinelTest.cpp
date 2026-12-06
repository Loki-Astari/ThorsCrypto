#include <gtest/gtest.h>
#include "base64.h"
#include <ranges>
#include <sstream>
#include <string>
#include <iterator>
#include <concepts>

/*
 * Why does Base64EncodeIterator need a sentinel?
 * ==============================================
 *
 * Before C++20 a range was always a pair of iterators of the SAME type:
 *
 *      for (auto loop = begin; loop != end; ++loop)     // begin and end are both type I
 *
 * C++20 ranges relaxed this. std::ranges::end() may return a "sentinel": an object of a
 * DIFFERENT type whose only job is to answer the question "is this iterator finished?".
 *
 *      std::ranges::begin(r)   -> std::ranges::iterator_t<r>
 *      std::ranges::end(r)     -> std::ranges::sentinel_t<r>     // may differ from the iterator
 *
 * A range where the two types are the same is a "common_range".
 *
 * Base64EncodeIterator<I> wraps the underlying iterator. Its operator== compares
 *
 *      Base64EncodeIterator<I>  ==  Base64EncodeIterator<I>          // same I on both sides
 *
 * So, without a sentinel, encoding a range means wrapping BOTH ends:
 *
 *      make_encode64(std::ranges::begin(r))  -> Base64EncodeIterator<iterator_t<R>>
 *      make_encode64(std::ranges::end(r))    -> Base64EncodeIterator<sentinel_t<R>>
 *
 * When iterator_t<R> != sentinel_t<R> these are two unrelated types and there is no
 * operator== between them, so the code does not compile.
 *
 * Base64EncodeSentinel<S> fixes this. The iterator gets one extra comparison:
 *
 *      Base64EncodeIterator<I>  ==  Base64EncodeSentinel<S>          // forwards to  I == S
 *
 * That works whenever the underlying iterator and sentinel can be compared, which every
 * range guarantees.
 *
 * The tests below check this with two concepts:
 *      EncodeWithoutSentinel<R>:   make_encode64(begin) == make_encode64(end)            compiles?
 *      EncodeWithSentinel<R>:      make_encode64(begin) == make_encode64_sentinel(end)   compiles?
 *
 * The "_NoSentinel" static_asserts show which ranges CANNOT be encoded without
 * Base64EncodeSentinel. If Base64EncodeSentinel is removed, the runtime tests that use
 * make_encode64_sentinel() stop compiling, because there is nothing else that can
 * mark the end of those ranges.
 */

using ThorsAnvil::Crypto::make_encode64;
using ThorsAnvil::Crypto::make_encode64_sentinel;

namespace
{

template<typename R>
concept EncodeWithoutSentinel = requires(R& r)
{
    { make_encode64(std::ranges::begin(r)) == make_encode64(std::ranges::end(r)) } -> std::convertible_to<bool>;
};

template<typename R>
concept EncodeWithSentinel = requires(R& r)
{
    { make_encode64(std::ranges::begin(r)) == make_encode64_sentinel(std::ranges::end(r)) } -> std::convertible_to<bool>;
};

// Could we instead fix up the range with std::views::common (which wraps iterator and sentinel
// into one std::common_iterator type) and avoid needing a sentinel at all?
template<typename R>
concept CanMakeCommon = requires(R& r)
{
    std::views::common(r);
};

// Encode everything from begin up to (but not including) end.
template<typename B, typename E>
std::string encode(B begin, E end)
{
    std::string result;
    for (; begin != end; ++begin) {
        result += *begin;
    }
    return result;
}

/*
 * A sentinel for a null terminated C-String.
 * The end is found by looking at the character, not by
 * knowing the position in advance, so there is no strlen() pass.
 * This is the standard example of why C++20 added sentinels.
 */
struct NullTerminated
{
    friend bool operator==(char const* p, NullTerminated) {return *p == '\0';}
};

}

// ---------------------------------------------------------------------------------------------
// 1: std::string: common range. The sentinel is NOT needed.
//    begin() and end() are both std::string::iterator, so make_encode64(end) has the same type
//    as make_encode64(begin). This is how all the original base64 tests work.
// ---------------------------------------------------------------------------------------------
static_assert(std::ranges::common_range<std::string>);
static_assert(EncodeWithoutSentinel<std::string>);
static_assert(EncodeWithSentinel<std::string>);        // The sentinel also works; it just isn't required.

// ---------------------------------------------------------------------------------------------
// 2: A pair of std::istreambuf_iterator<char> (or std::istream_iterator<char>): common range.
//    The sentinel is NOT needed.
//    The "end" is a default-constructed istreambuf_iterator: same type as begin.
//    This is the stream case from NisseMCP. It is blocked by Base64EncodeView's
//    forward_range requirement, not by the lack of a sentinel.
// ---------------------------------------------------------------------------------------------
using StreamBufRange = std::ranges::subrange<std::istreambuf_iterator<char>>;
static_assert(std::ranges::common_range<StreamBufRange>);
static_assert(!std::ranges::forward_range<StreamBufRange>);   // Single pass: this is what Base64EncodeView rejects.
static_assert(EncodeWithoutSentinel<StreamBufRange>);

TEST(base64SentinelTest, StreamBufIteratorPairNeedsNoSentinel)
{
    std::stringstream   stream("any carnal pleasure");
    std::string result = encode(make_encode64(std::istreambuf_iterator<char>{stream}),
                                make_encode64(std::istreambuf_iterator<char>{}));

    EXPECT_EQ("YW55IGNhcm5hbCBwbGVhc3VyZQ==", result);
}

// ---------------------------------------------------------------------------------------------
// 3: std::ranges::istream_view<char>: NOT a common range. The sentinel IS needed.
//
//    begin(view) -> basic_istream_view::iterator  (an internal type)
//    end(view)   -> std::default_sentinel_t
//
//    Without a sentinel we would have to compare
//          Base64EncodeIterator<istream_view::iterator> == Base64EncodeIterator<std::default_sentinel_t>
//    and no such operator exists.
//
//    std::views::common cannot rescue us either: std::common_iterator requires a copyable
//    iterator, and istream_view's iterator is move-only (it shares the stream state).
// ---------------------------------------------------------------------------------------------
using StreamView = std::ranges::istream_view<char>;
static_assert(!std::ranges::common_range<StreamView>);
static_assert(std::same_as<std::ranges::sentinel_t<StreamView>, std::default_sentinel_t>);
static_assert(!std::copyable<std::ranges::iterator_t<StreamView>>);
static_assert(!EncodeWithoutSentinel<StreamView>);      // Would not compile without the sentinel.
static_assert(!CanMakeCommon<StreamView>);              // And there is no workaround.
static_assert(EncodeWithSentinel<StreamView>);

TEST(base64SentinelTest, IstreamViewRequiresSentinel)
{
    std::stringstream   stream("any carnal pleasure");
    stream >> std::noskipws;            // istream_view uses operator>>, which would skip spaces.
    StreamView          view(stream);

    // Without Base64EncodeSentinel the only option would be
    //      make_encode64(std::ranges::end(view))
    // which gives a Base64EncodeIterator<std::default_sentinel_t> and the loop
    // condition `begin != end` in encode() would not compile.
    std::string result = encode(make_encode64(std::ranges::begin(view)),
                                make_encode64_sentinel(std::ranges::end(view)));

    EXPECT_EQ("YW55IGNhcm5hbCBwbGVhc3VyZQ==", result);
}

// ---------------------------------------------------------------------------------------------
// 4: A range adaptor: std::views::take_while. NOT a common range. The sentinel IS needed.
//
//    Many range adaptors return a sentinel because the end is not known in advance.
//    take_while does not know where the range ends until the predicate fails, so its
//    end() is a sentinel that runs the predicate when compared.
//
//    Here std::views::common WOULD work (string iterators are copyable), but it is an extra
//    wrapper the caller must know to add. With the sentinel the adaptor can be used directly.
// ---------------------------------------------------------------------------------------------
namespace
{
    auto notSemiColon = [](char c){return c != ';';};
    using TakeWhile = decltype(std::declval<std::string&>() | std::views::take_while(notSemiColon));
}
static_assert(!std::ranges::common_range<TakeWhile>);
static_assert(!EncodeWithoutSentinel<TakeWhile>);       // Would not compile without the sentinel.
static_assert(EncodeWithSentinel<TakeWhile>);

TEST(base64SentinelTest, TakeWhileRequiresSentinel)
{
    std::string input = "sure.;this part is not encoded";
    auto        view  = input | std::views::take_while(notSemiColon);

    std::string result = encode(make_encode64(std::ranges::begin(view)),
                                make_encode64_sentinel(std::ranges::end(view)));

    EXPECT_EQ("c3VyZS4=", result);      // base64("sure.")
}

// ---------------------------------------------------------------------------------------------
// 5: Null terminated C-String with a custom sentinel. NOT a common range. The sentinel IS needed.
//
//    The range is [char const*, NullTerminated). The end is discovered by reading the data,
//    which is the classic motivating example for C++20 sentinels. A null terminated string
//    has no "end pointer" until it has been scanned once with strlen().
// ---------------------------------------------------------------------------------------------
using CString = std::ranges::subrange<char const*, NullTerminated>;
static_assert(!std::ranges::common_range<CString>);
static_assert(!EncodeWithoutSentinel<CString>);         // Would not compile without the sentinel.
static_assert(EncodeWithSentinel<CString>);

TEST(base64SentinelTest, NullTerminatedStringRequiresSentinel)
{
    char const* input = "asure.";

    // Without a sentinel the caller would first have to compute input + std::strlen(input),
    // walking the string an extra time, just to produce an end iterator of the same type.
    std::string result = encode(make_encode64(input), make_encode64_sentinel(NullTerminated{}));

    EXPECT_EQ("YXN1cmUu", result);      // base64("asure.")
}
