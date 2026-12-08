package main

import "testing"

func TestTeamsWorkerPlan(t *testing.T) {
	cases := []struct {
		name      string
		requested int
		want      int
		wantErr   bool
	}{
		{"девять потоков — один звонок", 9, 9, false},
		{"максимум", 54, 54, false},
		{"меньше группы", 8, 0, true},
		{"не кратно девяти", 10, 0, true},
		{"больше предела", 63, 0, true},
		{"ноль", 0, 0, true},
		{"отрицательное", -9, 0, true},
	}
	for _, c := range cases {
		got, err := teamsWorkerPlan(c.requested)
		if c.wantErr {
			if err == nil {
				t.Errorf("%s: teamsWorkerPlan(%d) = %d, ожидалась ошибка", c.name, c.requested, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: teamsWorkerPlan(%d): %v", c.name, c.requested, err)
			continue
		}
		if got != c.want {
			t.Errorf("%s: teamsWorkerPlan(%d) = %d, ожидалось %d", c.name, c.requested, got, c.want)
		}
	}
}
