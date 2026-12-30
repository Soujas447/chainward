import Link from "next/link";

export default function NotFound() {
  return <div className="p-6"><p className="text-base font-medium">This page does not exist.</p><Link href="/" className="mt-2 inline-block text-brass-ink underline underline-offset-4">Go to the live map</Link></div>;
}
