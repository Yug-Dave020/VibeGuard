"use client";

import type { MouseEvent, ReactNode } from "react";
import { motion, useMotionTemplate, useMotionValue } from "framer-motion";

interface SpotlightSurfaceProps {
  children: ReactNode;
  className?: string;
  spotlightSize?: number;
  active?: boolean;
}

export function SpotlightSurface({
  children,
  className = "",
  spotlightSize = 260,
  active = false,
}: SpotlightSurfaceProps) {
  const mouseX = useMotionValue(-1000);
  const mouseY = useMotionValue(-1000);

  function handleMouseMove(event: MouseEvent<HTMLDivElement>) {
    const rect = event.currentTarget.getBoundingClientRect();
    mouseX.set(event.clientX - rect.left);
    mouseY.set(event.clientY - rect.top);
  }

  function handleMouseLeave() {
    mouseX.set(-1000);
    mouseY.set(-1000);
  }

  const surfaceGlow = useMotionTemplate`radial-gradient(${spotlightSize}px circle at ${mouseX}px ${mouseY}px, rgba(255, 255, 255, 0.055), transparent 75%)`;
  const borderGlow = useMotionTemplate`radial-gradient(${Math.round(spotlightSize * 0.75)}px circle at ${mouseX}px ${mouseY}px, rgba(255, 255, 255, 0.22), transparent 72%)`;

  return (
    <div
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      className={`group relative overflow-hidden ${className}`}
    >
      <motion.div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 rounded-[inherit] opacity-0 transition-opacity duration-200 group-hover:opacity-100"
        style={{ background: surfaceGlow }}
      />
      <motion.div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 rounded-[inherit] p-[1px] opacity-0 transition-opacity duration-200 group-hover:opacity-100"
        style={{
          background: borderGlow,
          WebkitMask:
            "linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0)",
          WebkitMaskComposite: "xor",
          maskComposite: "exclude",
        }}
      />
      {active ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-[inherit] ring-1 ring-inset ring-[#5E6AD2]/50"
        />
      ) : null}
      <div className="relative z-10 min-w-0">{children}</div>
    </div>
  );
}
