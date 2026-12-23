import { ScannerDashboard } from "@/components/ScannerDashboard";

export default function HomePage() {
  const apiBaseUrl =
    process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

  return (
    <main className="min-h-screen overflow-x-hidden bg-[#08090A] text-[#F7F8F8]">
      <ScannerDashboard apiBaseUrl={apiBaseUrl} />
    </main>
  );
}
