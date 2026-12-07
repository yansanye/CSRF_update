import { useState } from "react";

export function Panel() {
  async function save(kind) {
    const options = { method: kind === "a" ? "POST" : "PUT", credentials: "include" };
    options.body = JSON.stringify({ x: 1 });
    await fetch("/api/save", options);
  }
  async function safe() {
    const headers = new Headers();
    headers.set("X-Custom-Guard", "t");
    await fetch("/api/safe", { method: "POST", headers, credentials: "include" });
    await fetch("/api/safe2", { method: "POST", headers: { "X-CSRF-Token": "t" } });
    await fetch("/api/read");
    await fetch("https://other.example/api", { method: "POST" });
  }
  return (
    <div>
      <form method="post" action="/login"><input name="u" /></form>
      <form method="post" action="/ok"><input type="hidden" name="csrf_token" /></form>
      <form method="post" action="/ok2"><CsrfField /></form>
      <form method="get" action="/search" />
    </div>
  );
}
