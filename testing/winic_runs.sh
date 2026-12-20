#!/bin/bash -l
#SBATCH -w genoa1
#SBATCH --ntasks=1               
#SBATCH --time=2:00:00
#SBATCH --cpu-freq=1500000-1500000:performance

module load likwid/5.2.2 
source ../venv/bin/activate

python generate_test_sets.py x86

srun likwid-pin -c 1 ../build-x86/winic TP -f 1.5 -o reg_tp_run1.yaml -i $(cat testset_x86_TP) > /dev/null
srun likwid-pin -c 1 ../build-x86/winic TP -f 1.5 -o reg_tp_run2.yaml -i $(cat testset_x86_TP) > /dev/null
srun likwid-pin -c 1 ../build-x86/winic TP -f 1.5 -o reg_tp_run3.yaml -i $(cat testset_x86_TP) > /dev/null

srun likwid-pin -c 1 ../build-x86/winic LAT -f 1.5 -o reg_lat_run1.yaml -i $(cat testset_x86_LAT) > /dev/null
srun likwid-pin -c 1 ../build-x86/winic LAT -f 1.5 -o reg_lat_run2.yaml -i $(cat testset_x86_LAT) > /dev/null
srun likwid-pin -c 1 ../build-x86/winic LAT -f 1.5 -o reg_lat_run3.yaml -i $(cat testset_x86_LAT) > /dev/null

cd ..
python -m analysis.cli diff testing/reg_lat_run1.yaml testing/reg_lat_run2.yaml -v > testing/diff_lat
python -m analysis.cli diff testing/reg_lat_run1.yaml testing/reg_lat_run3.yaml -v >> testing/diff_lat
python -m analysis.cli diff testing/reg_lat_run2.yaml testing/reg_lat_run3.yaml -v >> testing/diff_lat

python -m analysis.cli diff testing/reg_tp_run1.yaml testing/reg_tp_run2.yaml -v > testing/diff_tp
python -m analysis.cli diff testing/reg_tp_run1.yaml testing/reg_tp_run3.yaml -v >> testing/diff_tp
python -m analysis.cli diff testing/reg_tp_run2.yaml testing/reg_tp_run3.yaml -v >> testing/diff_tp
cd -

# now excludes instructions in the lat and tp diffs 
python testing/generate_test_sets.py x86
