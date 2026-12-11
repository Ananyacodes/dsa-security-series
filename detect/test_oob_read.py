from hypothesis import given, strategies as st
from vulnerable.oob_read import handle_heartbeat_vulnerable, write_request
from hardened.oob_read import handle_heartbeat_fixed
MAX_HEARTBEAT_BYTES = 256  
MAX_REAL_DATA_BYTES = 64   

class HeartbeatCase:
    __slots__ = ("real_data", "claimed_len", "actual_len")

    def __init__(self, real_data: bytes, claimed_len: int, actual_len: int) -> None:
        self.real_data = real_data
        self.claimed_len = claimed_len
        self.actual_len = actual_len

    @property
    def is_oversized_claim(self) -> bool:
        return self.claimed_len > self.actual_len

    def __repr__(self) -> str:
        return (
            f"HeartbeatCase(real_data={self.real_data!r}, "
            f"claimed_len={self.claimed_len}, actual_len={self.actual_len})"
        )

@st.composite
def heartbeat_cases(draw: st.DrawFn) -> HeartbeatCase:
    real_data = draw(st.binary(min_size=1, max_size=MAX_REAL_DATA_BYTES))
    claimed_len = draw(st.integers(min_value=0, max_value=MAX_HEARTBEAT_BYTES))

    actual_len = write_request(real_data)          
    return HeartbeatCase(real_data, claimed_len, actual_len)

@given(case=heartbeat_cases())
def test_vulnerable_leaks_stale_bytes(case: HeartbeatCase) -> None:
    result = handle_heartbeat_vulnerable(case.claimed_len)

    if case.is_oversized_claim:
        expected_len = min(case.claimed_len, MAX_HEARTBEAT_BYTES)
        assert len(result) == expected_len, (
            f"leak size mismatch: {len(result)=} {expected_len=} {case}"
        )


@given(case=heartbeat_cases())
def test_fixed_rejects_oversized_claim(case: HeartbeatCase) -> None:"
    result = handle_heartbeat_fixed(case.claimed_len, case.actual_len)

    if case.is_oversized_claim:
        assert result is None, (
            f"oversized claim leaked {len(result)} bytes: {case}"
        )
    else:
        assert result is not None, f"honest claim wrongly rejected: {case}"
        assert len(result) == case.claimed_len, (
            f"{len(result)=} {case.claimed_len=} {case}"
        )

def main() -> None:
    examples: list[tuple[bytes, int]] = [
        (b"A" * 4, 4),     
        (b"A" * 4, 64),    
        (b"A" * 4, 0),    
    ]

    for real_data, claimed_len in examples:
        actual_len = write_request(real_data)
        leaked = handle_heartbeat_vulnerable(claimed_len)
        rejected = handle_heartbeat_fi
if __name__ == "__main__":
    main()
