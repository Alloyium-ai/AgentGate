// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Dan Metcalf
import React from "react";
import { Layers, LockKeyhole, ShieldHalf } from "lucide-react";
import { isCustomerPolicy } from "./api";

export function PolicySwitcher({ page }: { page: "profiles" | "policies" }) {
  return (
    <nav className="policy-switch" aria-label="Policy type">
      <a href="#/profiles" aria-current={page === "profiles" ? "page" : undefined}>
        <ShieldHalf size={16} /> Access profiles
      </a>
      <a href="#/policies" aria-current={page === "policies" ? "page" : undefined}>
        <Layers size={16} /> Full policies
      </a>
    </nav>
  );
}

export function PolicyNotice() {
  return (
    <div className="policy-note" role="note">
      <LockKeyhole size={16} />
      {isCustomerPolicy() ? (
        <span>
          <strong>Review only.</strong> You can save and submit drafts. Approval, publication and execution stay
          blocked until kernel qualification.
        </span>
      ) : (
        <span>
          <strong>Fixture mode.</strong> Only controlled IPv4 TCP endpoints and selected file writes are available.
        </span>
      )}
    </div>
  );
}
