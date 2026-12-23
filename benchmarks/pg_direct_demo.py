"""A short, reproducible P2-G demo using only disposable loopback PostgreSQL 16."""
from benchmarks.pg_direct_soak import run
from benchmarks.pg_ha import Cluster
from benchmarks.pg_native_compare import DirectCluster
from benchmarks.pg_native_fault import exercise
from nomos_v2.direct import DirectEngine


def main():
    print("Nomos P2-G | 한 호스트에 띄운 PostgreSQL 복제 쌍 2개 · 모의 배차", flush=True)
    print("1. 예산 서버와 연결을 끊고, 실행기 4개에 같은 주문 100건을 보냅니다.", flush=True)
    with Cluster() as allocator, Cluster() as spending:
        fault = exercise(allocator, spending, DirectEngine)
    print(f"   {fault['clients']-fault['losing_batches']}개 실행기만 성공했습니다.")
    print(f"   복제 중단 {fault['standby_outages']}회, 응답 불명 {fault['cancelled_sync_waits']}회, "
          f"장애 전환 {len(fault['promotions_ms'])}회를 대조했습니다.")
    print(f"   확정 {fault['committed_orders']}건 · 거절 {fault['refused']}건 · "
          f"정산 {fault['committed']:,}원 / 예산 {fault['budget']:,}원 · 보류 {fault['held']}원")
    print("2. 원장 4개에서 주문 1만 건을 처리하고, 영수증 기록 직후 주 서버를 중단합니다.", flush=True)
    with Cluster() as allocator, DirectCluster() as spending:
        spending.inspect()
        result = run(allocator, spending, 10_000, 1)
    print(f"   복구 {result['recovered_orders']:,}건 포함 {result['verified_orders']:,}건 검증 완료")
    print(f"   정상 처리 {result['dispatch_rps']:,.0f}건/초 · P95 {result['dispatch_p95_ms']:.3f}ms · "
          f"장애 전환 및 복제 복구 {result['max_promotion_ms']:,.0f}ms")
    print("3. 비교 기준인 P2-D와의 배수는 별도 교차 시험에서만 계산합니다.")


if __name__ == "__main__":
    main()
