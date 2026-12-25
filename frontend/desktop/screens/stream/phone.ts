// Whether the screens are showing their phone layout (600 px and narrower).
import { useEffect, useState } from "preact/hooks";

const QUERY = "(max-width: 600px)";

export function usePhone(): boolean {
  const [phone, setPhone] = useState(() => window.matchMedia(QUERY).matches);
  useEffect(() => {
    const media = window.matchMedia(QUERY);
    const change = () => setPhone(media.matches);
    change();
    media.addEventListener("change", change);
    return () => media.removeEventListener("change", change);
  }, []);
  return phone;
}
