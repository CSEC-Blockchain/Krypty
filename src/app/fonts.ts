import { Instrument_Serif, Space_Grotesk } from "next/font/google";

/** Hero display face: Space Grotesk (CSEC ASTU identity) with an Instrument Serif italic accent. Self-hosted at build. */
export const display = Space_Grotesk({ subsets: ["latin"], weight: ["500", "600", "700"], variable: "--font-display", display: "swap" });
export const accent = Instrument_Serif({ subsets: ["latin"], weight: "400", style: "italic", variable: "--font-accent", display: "swap" });
