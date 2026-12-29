import { redirect } from "next/navigation";

export default function HomePage() {
  redirect("/live"); // which checks the sign-in
}
