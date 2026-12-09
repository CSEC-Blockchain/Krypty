import { FindingDetail } from "@/components/FindingDetail";

export default async function FindingPage({ params }: { params: Promise<{ id: string; fid: string }> }) {
  const { id, fid } = await params;
  return <FindingDetail scanId={id} findingId={fid} />;
}
