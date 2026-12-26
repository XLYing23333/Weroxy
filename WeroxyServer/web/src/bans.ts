export const presets = [1800, 3600, 86400, 604800, 2592000];
export const maxMinutes = 365 * 24 * 60;
export type BanTarget = {
  scope: "global" | "device" | "forward";
  device?: string;
  listen?: string;
  cidr?: string;
  cidrs?: string[];
};

export function validDuration(seconds: number | null) {
  return seconds === null || Number.isInteger(seconds) && seconds >= 60 && seconds <= maxMinutes * 60 && seconds % 60 === 0;
}

export function durationBody(seconds: number | null) {
  if (!validDuration(seconds)) throw new RangeError("invalid_ttl");
  return seconds === null ? { permanent: true } : { permanent: false, ttl_sec: seconds };
}

export function timeLeft(expires: string, now: number) {
  const seconds = Math.ceil((Date.parse(expires) - now) / 1000);
  if (seconds <= 0) return "";
  const days = Math.floor(seconds / 86400);
  const clock = [Math.floor(seconds / 3600) % 24, Math.floor(seconds / 60) % 60, seconds % 60]
    .map(n => String(n).padStart(2, "0")).join(":");
  return (days ? days + "d " : "") + clock;
}
