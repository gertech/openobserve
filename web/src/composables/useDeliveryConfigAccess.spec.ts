// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

import { effectScope, reactive, ref } from "vue";
import { afterEach, describe, expect, it, vi } from "vitest";
import { readMembership } from "@/composables/useDashboardRbac";
import { useDeliveryConfigAccess } from "./useDeliveryConfigAccess";

const state = reactive({ selectedOrganization: { identifier: "first" } });
vi.mock("vuex", () => ({ useStore: () => ({ state }) }));
vi.mock("@/aws-exports", () => ({ default: { isEnterprise: "false", isCloud: "false" } }));
vi.mock("@/composables/useDashboardRbac", () => ({ readMembership: vi.fn() }));
afterEach(() => {
  vi.resetAllMocks();
  state.selectedOrganization.identifier = "first";
});

const query = (data: unknown[]) => ({
  queryKey: ["delivery-test", Math.random()],
  queryFn: async () => data,
});

describe("alert delivery config access", () => {
  it("reads the list for managers and returns none for scoped members", async () => {
    vi.mocked(readMembership).mockResolvedValueOnce({ enabled: true, can_manage: true } as never);
    const list = ref<unknown[]>([]);
    const scope = effectScope();
    const access = scope.run(() => useDeliveryConfigAccess([list], () => {}))!;
    const fetchList = vi.fn(async () => [{ name: "ops" }]);
    expect(await access.fetch({ queryKey: ["mgr"], queryFn: fetchList }, list)).toEqual([
      { name: "ops" },
    ]);

    state.selectedOrganization.identifier = "second";
    vi.mocked(readMembership).mockResolvedValueOnce({ enabled: true, can_manage: false } as never);
    const denied = vi.fn(async () => [{ name: "secret" }]);
    expect(await access.fetch({ queryKey: ["member"], queryFn: denied }, list)).toEqual([]);
    expect(denied).not.toHaveBeenCalled();
    scope.stop();
  });

  it("clears and reloads on an org switch, and keeps a late read from the old org out", async () => {
    vi.mocked(readMembership).mockResolvedValue({ enabled: false } as never);
    const list = ref<unknown[]>([{ name: "kept" }]);
    const reload = vi.fn();
    const scope = effectScope();
    const access = scope.run(() => useDeliveryConfigAccess([list], reload))!;
    const late = access.fetch(query([{ name: "old-org" }]), list);
    state.selectedOrganization.identifier = "second";
    expect(list.value).toEqual([]);
    expect(reload).toHaveBeenCalledOnce();
    list.value = [{ name: "new-org" }];
    expect(await late).toEqual([{ name: "new-org" }]);
    scope.stop();
  });
});
